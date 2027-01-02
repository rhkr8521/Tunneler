// Tunneler.app: 토큰을 붙여 넣고 연결 상태를 보는 창과 메뉴 막대. 연결은 서비스가 맡으므로 닫아도 된다.
import AppKit
import SwiftUI

let korean = Locale.preferredLanguages.first?.hasPrefix("ko") ?? false
func L(_ ko: String, _ en: String) -> String { korean ? ko : en }

let data = "/Library/Application Support/Tunneler"
let helper = data + "/client/tunneler-client"
let releases = "https://github.com/rhkr8521/Tunneler/releases/latest"

// MARK: - 관리자 권한

/// 서비스를 바꾸는 명령은 관리자 암호가 필요하다. 암호 창이 떠 있는 동안 창이 멈추지 않게 이 프로그램을 한 번 더 실행해서 부른다.
enum Admin {
    enum Result: Equatable { case done, cancelled, failed(String) }

    static func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// --admin으로 실행된 쪽
    static func child(_ arguments: [String]) -> Never {
        let command = (["/usr/bin/env", "LANG=" + (korean ? "ko_KR.UTF-8" : "en_US.UTF-8"), helper] + arguments).map(quoted).joined(separator: " ")
        let text = command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        var source = "do shell script \"\(text)\" with prompt \"\(L("Tunneler가 연결 설정을 바꾸려고 합니다.", "Tunneler wants to change its connection."))\" with administrator privileges"
        #if TEST
        let environment = ProcessInfo.processInfo.environment
        if let user = environment["TEST_ADMIN"] { source = "do shell script \"\(text)\" user name \"\(user)\" password \"\(environment["TEST_ADMIN_PASSWORD"] ?? "")\" with administrator privileges" }
        #endif
        var error: NSDictionary?
        NSAppleScript(source: source)?.executeAndReturnError(&error)
        guard let error else { exit(0) }
        if error[NSAppleScript.errorNumber] as? Int == -128 { exit(2) }
        FileHandle.standardError.write(((error[NSAppleScript.errorMessage] as? String) ?? "").data(using: .utf8)!)
        exit(1)
    }

    static func run(_ arguments: [String]) async -> Result {
        await withCheckedContinuation { finish in
            let process = Process(), errors = Pipe()
            process.executableURL = Bundle.main.executableURL
            process.arguments = ["--admin"] + arguments
            process.standardError = errors
            process.terminationHandler = { process in
                let text = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                finish.resume(returning: process.terminationStatus == 0 ? .done : process.terminationStatus == 2 ? .cancelled : .failed(text))
            }
            do { try process.run() } catch { finish.resume(returning: .failed(error.localizedDescription)) }
        }
    }
}

// MARK: - 상태

@MainActor final class Model: ObservableObject {
    enum Phase: Equatable { case form, on, wait, bad, off }
    struct View: Equatable {
        var phase = Phase.form, name = "", detail = "", server = "", links = 0, automatic = true
    }

    @Published var view = View()
    @Published var editing = false
    @Published var busy = false
    @Published var problem = ""
    @Published var newest = ""
    @Published var updating = false
    @Published var percent = 0
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
    var changed: () -> Void = {}

    private struct Status: Decodable { var links = 0, name = "", error = "", refused = "" }
    private struct Info: Decodable { var server: String }
    private struct Progress: Decodable { var percent: Int }
    private func read<T: Decodable>(_ type: T.Type, _ name: String) -> T? {
        FileManager.default.contents(atPath: "\(data)/\(name)").flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    /// 서비스는 실행하는 동안 이 파일을 잠가 둔다.
    private var running: Bool {
        let file = open(data + "/state/running", O_RDONLY)
        guard file >= 0 else { return false }
        defer { close(file) }
        if flock(file, LOCK_SH | LOCK_NB) == 0 { flock(file, LOCK_UN); return false }
        return errno == EWOULDBLOCK
    }

    var hasNewer: Bool { !newest.isEmpty && newest.compare(version, options: .numeric) == .orderedDescending }
    var configured: Bool { !view.server.isEmpty }

    func refresh() {
        if updating, let now = read(Progress.self, "update.json") { percent = now.percent }
        var next = View()
        next.server = read(Info.self, "info.json")?.server ?? ""
        next.automatic = FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.tunneler.client.plist")
        if !next.server.isEmpty {
            let now = read(Status.self, "state/status.json") ?? Status()
            next.name = now.name
            if busy { next.phase = .wait }
            else if !running { next.phase = .off }
            else if now.links > 0 { next.phase = .on; next.links = now.links }
            else if !now.refused.isEmpty {
                next.phase = .bad
                next.detail = now.refused == "too_many_replicas" ? L("이 터널에 연결할 수 있는 컴퓨터 수를 넘었습니다.", "This tunnel already has as many computers as it allows.")
                    : L("서버가 이 토큰을 거부했습니다.", "The server refused this token.")
            } else { next.phase = .wait; next.detail = now.error }
        }
        if next != view { view = next; changed() }
    }

    private func work(_ arguments: [String], after: @escaping () -> Void = {}) async {
        guard !busy else { return }
        busy = true; problem = ""; refresh()
        let result = await Admin.run(arguments)
        after()
        busy = false
        if case .failed(let why) = result { problem = why.isEmpty ? L("작업을 마치지 못했습니다.", "That did not work.") : why }
        refresh()
    }

    func connect(_ text: String) async {
        guard let found = text.range(of: "eyJ[A-Za-z0-9_-]{60,2000}", options: .regularExpression) else {
            problem = L("토큰이 올바르지 않습니다. 전체를 복사했는지 확인하세요.", "This is not a valid token. Check that you copied all of it.")
            return
        }
        // 토큰이 프로세스 목록에 보이지 않게 이 사용자만 읽는 파일로 넘긴다
        let file = NSTemporaryDirectory() + "tunneler-" + UUID().uuidString
        guard FileManager.default.createFile(atPath: file, contents: Data(text[found].utf8), attributes: [.posixPermissions: 0o600]) else { return }
        await work(["install", file]) { try? FileManager.default.removeItem(atPath: file) }
        if problem.isEmpty && configured { editing = false }
    }

    func start() async { await work(["start"]) }
    func stop() async { await work(["stop"]) }
    func setAutomatic(_ on: Bool) async { await work(["auto", on ? "on" : "off"]) }
    func uninstall() async { await work(["service", "uninstall"]) }

    func look() async {
        var request = URLRequest(url: URL(string: releases)!, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        request.httpMethod = "HEAD"
        guard let (_, response) = try? await URLSession.shared.data(for: request), let last = response.url?.lastPathComponent,
              last.range(of: "^v\\d{1,6}\\.\\d{1,6}\\.\\d{1,6}$", options: .regularExpression) != nil else { return }
        newest = String(last.dropFirst())
        changed()
    }

    /// 잘되면 설치 패키지가 이 창을 닫고 새 창을 연다.
    func update() async {
        guard !updating, !busy else { return }
        updating = true; percent = 0; problem = ""
        let result = await Admin.run(["update", newest])
        updating = false
        if case .failed(let why) = result { problem = why.isEmpty ? L("새 버전을 설치하지 못했습니다.", "Could not install the new version.") : why }
    }

    func openDashboard() {
        if let url = URL(string: view.server), ["http", "https"].contains(url.scheme) { NSWorkspace.shared.open(url) }
    }

    func openLog() {
        let log = data + "/state/client.log"
        if FileManager.default.isReadableFile(atPath: log) { NSWorkspace.shared.open(URL(fileURLWithPath: log)) }
        else { problem = L("로그는 관리자 계정에서 볼 수 있습니다.", "Only administrators can open the log.") }
    }
}

// MARK: - 모양

func shade(_ light: Int, _ dark: Int) -> NSColor {
    NSColor(name: nil) { look in
        let hex = look.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        return NSColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
    }
}

enum Ink {
    static let window = shade(0xf3f5f2, 0x1a201d)
    static let surface = Color(nsColor: shade(0xffffff, 0x222a26)), line = Color(nsColor: shade(0xdbe1db, 0x33403a))
    static let text = Color(nsColor: shade(0x18231d, 0xe4ebe6)), muted = Color(nsColor: shade(0x5a675f, 0x98a69e))
    static let accent = Color(nsColor: shade(0x1f6b47, 0x58b98a)), onAccent = Color(nsColor: shade(0xffffff, 0x0b1a12))
    static let button = Color(nsColor: shade(0xffffff, 0x2c3631)), edge = Color(nsColor: shade(0xc9d1cb, 0x3d4a44))
    static let good = Color(nsColor: shade(0x1f8a55, 0x58b98a)), wait = Color(nsColor: shade(0xb87c23, 0xe2ad54))
    static let bad = Color(nsColor: shade(0xb3352c, 0xef8379)), idle = Color(nsColor: shade(0x98a69e, 0x6c7a72))
}

struct Press: ButtonStyle {
    var main = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some SwiftUI.View {
        configuration.label.font(.system(size: 13, weight: main ? .semibold : .regular)).lineLimit(1).fixedSize()
            .foregroundColor(main ? Ink.onAccent : Ink.text).padding(.horizontal, 13).frame(height: 30)
            .background(RoundedRectangle(cornerRadius: 7).fill(main ? Ink.accent : Ink.button))
            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(main ? Ink.accent : Ink.edge))
            .opacity(!enabled ? 0.45 : configuration.isPressed ? 0.75 : 1).contentShape(Rectangle())
    }
}

/// 기본 스위치와 막대는 창이 뒤로 가면 회색이 되어 꺼진 것처럼 보인다
struct Switch: ToggleStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some SwiftUI.View {
        Button { configuration.isOn.toggle() } label: {
            Capsule().fill(configuration.isOn ? Ink.accent : Ink.edge).frame(width: 38, height: 22)
                .overlay(Circle().fill(.white).shadow(color: .black.opacity(0.2), radius: 1, y: 1).padding(2), alignment: configuration.isOn ? .trailing : .leading)
                .opacity(enabled ? 1 : 0.5).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityValue(configuration.isOn ? L("켬", "On") : L("끔", "Off"))
    }
}

struct Bar: ProgressViewStyle {
    func makeBody(configuration: Configuration) -> some SwiftUI.View {
        GeometryReader { space in
            Capsule().fill(Ink.edge).overlay(Capsule().fill(Ink.accent).frame(width: space.size.width * (configuration.fractionCompleted ?? 0)), alignment: .leading)
        }.frame(height: 6)
    }
}

struct Card<Content: SwiftUI.View>: SwiftUI.View {
    @ViewBuilder var content: Content
    var body: some SwiftUI.View {
        VStack(spacing: 0) { content }.padding(.horizontal, 14)
            .background(RoundedRectangle(cornerRadius: 10).fill(Ink.surface)).overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Ink.line))
    }
}

struct Row<Content: SwiftUI.View>: SwiftUI.View {
    var title: String
    @ViewBuilder var content: Content
    var body: some SwiftUI.View {
        HStack { Text(title).foregroundColor(Ink.muted); Spacer(minLength: 16); content }.frame(height: 42)
    }
}

// MARK: - 창

struct Main: SwiftUI.View {
    @ObservedObject var model: Model
    @State private var token = ""
    @FocusState private var typing: Bool

    private var form: Bool { model.editing || !model.configured }

    var body: some SwiftUI.View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 18) {
                head
                if form { tokenCard } else { statusCard }
                if !model.problem.isEmpty { Text(model.problem).foregroundColor(Ink.bad).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
                HStack(spacing: 8) { Spacer(minLength: 0); actions }.disabled(model.busy || model.updating)
            }.padding(EdgeInsets(top: 14, leading: 22, bottom: 20, trailing: 22))
            Divider().overlay(Ink.line)
            foot
        }
        .font(.system(size: 13)).foregroundColor(Ink.text).frame(width: 460).background(Color(nsColor: Ink.window))
    }

    private var head: some SwiftUI.View {
        HStack(spacing: 14) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 64, height: 64).padding(-6)  // 아이콘 둘레의 여백만큼 키운다
            VStack(alignment: .leading, spacing: 2) {
                if form { Text(L("이 Mac 연결하기", "Connect this Mac")).font(.system(size: 20, weight: .bold)) } else {
                    HStack(spacing: 9) {
                        Circle().fill(dot).frame(width: 11, height: 11)
                        Text(title).font(.system(size: 20, weight: .bold))
                    }
                    let second = model.view.detail.isEmpty ? model.view.name : model.view.detail
                    if !second.isEmpty { Text(second).font(.system(size: 14)).foregroundColor(Ink.muted).lineLimit(3).fixedSize(horizontal: false, vertical: true) }
                }
            }
        }.frame(minHeight: 52)
    }

    private var title: String { statusTitle(model.view.phase) }
    private var dot: Color {
        switch model.view.phase { case .on: return Ink.good; case .bad: return Ink.bad; case .off, .form: return Ink.idle; case .wait: return Ink.wait }
    }

    private var tokenCard: some SwiftUI.View {
        Card {
            VStack(alignment: .leading, spacing: 7) {
                Text(L("터널 토큰", "Tunnel token")).fontWeight(.semibold)
                SecureField("", text: $token).textFieldStyle(.plain).focused($typing).padding(.horizontal, 10).frame(height: 32)
                    .background(RoundedRectangle(cornerRadius: 7).fill(Color(nsColor: Ink.window)))
                    .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(typing ? Ink.accent : Ink.edge))
                    .accessibilityLabel(L("터널 토큰", "Tunnel token")).onSubmit(submit)
            }.padding(.vertical, 14)
        }.onAppear { typing = true }
    }

    private var statusCard: some SwiftUI.View {
        Card {
            Row(title: L("서버", "Server")) { Text(URL(string: model.view.server)?.host ?? model.view.server).fontWeight(.semibold).textSelection(.enabled) }
            if model.view.phase == .on {
                Divider().overlay(Ink.line)
                Row(title: L("연결", "Links")) { Text(L("\(model.view.links)개", "\(model.view.links)")).fontWeight(.semibold) }
            }
            Divider().overlay(Ink.line)
            Row(title: L("Mac을 켜면 자동 연결", "Connect when this Mac starts")) {
                Toggle("", isOn: Binding(get: { model.view.automatic }, set: { on in Task { await model.setAutomatic(on) } }))
                    .toggleStyle(Switch()).labelsHidden().accessibilityLabel(L("Mac을 켜면 자동 연결", "Connect when this Mac starts"))
            }.disabled(model.busy || model.updating)
        }
    }

    @ViewBuilder private var actions: some SwiftUI.View {
        if form {
            if model.editing { Button(L("취소", "Cancel")) { model.editing = false; model.problem = ""; token = "" }.buttonStyle(Press()).keyboardShortcut(.cancelAction) }
            Button(L("연결", "Connect"), action: submit).buttonStyle(Press(main: true)).disabled(token.isEmpty)
        } else {
            let bad = model.view.phase == .bad
            Button(L("로그", "Log")) { model.openLog() }.buttonStyle(Press())
            if !bad { Button(L("토큰 바꾸기", "Change token")) { change() }.buttonStyle(Press()) }
            if model.view.phase == .off { Button(L("시작", "Start")) { Task { await model.start() } }.buttonStyle(Press()) }
            else { Button(L("중지", "Stop")) { Task { await model.stop() } }.buttonStyle(Press()) }
            if bad { Button(L("토큰 바꾸기", "Change token")) { change() }.buttonStyle(Press(main: true)) }
            else { Button(L("대시보드 열기", "Open dashboard")) { model.openDashboard() }.buttonStyle(Press(main: true)) }
        }
    }

    private func change() { token = ""; model.problem = ""; model.editing = true }
    private func submit() { Task { await model.connect(token); if !form { token = "" } } }

    private var foot: some SwiftUI.View {
        HStack(spacing: 9) {
            if model.updating {
                Text(model.percent < 100 ? L("\(model.newest) 내려받는 중", "Downloading \(model.newest)") : L("\(model.newest) 설치하는 중", "Installing \(model.newest)"))
                ProgressView(value: Double(model.percent), total: 100).progressViewStyle(Bar())
                Text("\(model.percent)%").monospacedDigit().frame(width: 36, alignment: .trailing)
            } else {
                Text(L("버전 \(model.version)", "Version \(model.version)"))
                if model.hasNewer {
                    Text(L("새 버전 \(model.newest)", "New version \(model.newest)")).fontWeight(.semibold).foregroundColor(Ink.text)
                    Spacer()
                    Button(L("업데이트", "Update")) { Task { await model.update() } }.buttonStyle(Press()).disabled(model.busy)
                } else {
                    if !model.newest.isEmpty { Text(L("최신 버전", "Up to date")).fontWeight(.semibold).foregroundColor(Ink.good) }
                    Spacer()
                }
            }
        }.font(.system(size: 12)).foregroundColor(Ink.muted).padding(.horizontal, 22).frame(height: 48)
    }
}

func statusTitle(_ phase: Model.Phase) -> String {
    switch phase {
    case .on: return L("연결됨", "Connected")
    case .wait: return L("연결하는 중…", "Connecting…")
    case .bad: return L("연결하지 못했습니다", "Could not connect")
    case .off, .form: return L("중지됨", "Stopped")
    }
}

// MARK: - 프로그램

@MainActor final class Delegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSWindowDelegate {
    let model = Model()
    private var window: NSWindow!, item: NSStatusItem?, quietly = false
    private var hidden: Bool {
        get { UserDefaults.standard.bool(forKey: "menuHidden") }
        set { UserDefaults.standard.set(newValue, forKey: "menuHidden") }
    }

    func applicationDidFinishLaunching(_ note: Notification) {
        model.refresh()
        if CommandLine.arguments.contains("--menu") {
            if hidden || !model.configured { NSApp.terminate(nil); return }
            quietly = true
        }
        mainMenu()
        let controller = NSHostingController(rootView: Main(model: model))
        controller.sizingOptions = .preferredContentSize
        window = NSWindow(contentViewController: controller)
        window.styleMask = [.titled, .closable, .miniaturizable]
        window.title = "Tunneler"
        window.titlebarAppearsTransparent = true
        window.backgroundColor = Ink.window
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        showItem()
        model.changed = { [weak self] in self?.item?.button?.toolTip = self.map { "Tunneler: " + statusTitle($0.model.view.phase) }; self?.item?.button?.appearsDisabled = self?.model.view.phase != .on }
        model.changed()
        if !quietly { show() }
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.tick() } }
        timer.tolerance = 0.3
        RunLoop.main.add(timer, forMode: .common)
        #if TEST
        Task { await Drive.run(self) }
        #endif
    }

    private var ticks = 0
    private func tick() {
        ticks += 1
        if window.isVisible || ticks % 5 == 0 { model.refresh() }
        if ticks % 86400 == 1 { Task { await model.look() } }
    }

    func show() {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func applicationShouldHandleReopen(_ app: NSApplication, hasVisibleWindows: Bool) -> Bool { show(); return true }
    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { false }
    func windowWillClose(_ note: Notification) {
        if item == nil { NSApp.terminate(nil) } else { NSApp.setActivationPolicy(.accessory) }
    }

    // 메뉴 막대
    private func showItem() {
        if let item { NSStatusBar.system.removeStatusItem(item) }
        item = nil
        if hidden { return }
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item?.button?.image = Self.arches
        item?.button?.setAccessibilityLabel("Tunneler")
        item?.menu = NSMenu()
        item?.menu?.delegate = self
        model.changed()
    }

    static let arches: NSImage = {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            for (radius, top) in [(6.5, 8.0), (2.3, 7.2)] as [(CGFloat, CGFloat)] {
                let path = NSBezierPath()
                path.lineWidth = 1.9
                path.lineCapStyle = .round
                path.move(to: NSPoint(x: 9 - radius, y: 3.5))
                path.line(to: NSPoint(x: 9 - radius, y: top))
                path.appendArc(withCenter: NSPoint(x: 9, y: top), radius: radius, startAngle: 180, endAngle: 0, clockwise: true)
                path.line(to: NSPoint(x: 9 + radius, y: 3.5))
                path.stroke()
            }
            return true
        }
        image.isTemplate = true
        return image
    }()

    func menuNeedsUpdate(_ menu: NSMenu) {
        model.refresh()
        menu.removeAllItems()
        func add(_ title: String, _ action: Selector?, _ enabled: Bool = true) {
            let entry = NSMenuItem(title: title, action: enabled ? action : nil, keyEquivalent: "")
            entry.target = self
            menu.addItem(entry)
        }
        let view = model.view
        add(model.configured ? statusTitle(view.phase) + (view.name.isEmpty ? "" : " · " + view.name) : L("아직 연결하지 않았습니다", "Not connected yet"), nil)
        menu.addItem(.separator())
        add(L("대시보드 열기", "Open dashboard"), #selector(dashboard), model.configured)
        add(L("Tunneler 열기", "Open Tunneler"), #selector(openWindow))
        if model.configured { add(view.phase == .off ? L("시작", "Start") : L("중지", "Stop"), #selector(toggle), !model.busy && !model.updating) }
        menu.addItem(.separator())
        add(L("메뉴 막대에서 숨기기", "Hide from the menu bar"), #selector(toggleItem))
    }

    @objc private func dashboard() { model.openDashboard() }
    @objc private func openWindow() { show() }
    @objc private func toggle() {
        Task {
            if model.view.phase == .off { await model.start() } else { await model.stop() }
            if !model.problem.isEmpty { show() }
        }
    }
    @objc private func toggleItem() {
        hidden.toggle()
        showItem()
        if hidden && !window.isVisible { NSApp.terminate(nil) }
    }
    @objc private func uninstall() {
        let alert = NSAlert()
        alert.messageText = L("Tunneler를 제거할까요?", "Remove Tunneler?")
        alert.informativeText = L("연결이 끊기고 저장한 토큰과 프로그램이 지워집니다.", "This disconnects the Mac and deletes the saved token and the program.")
        alert.addButton(withTitle: L("제거", "Remove")).hasDestructiveAction = true
        alert.addButton(withTitle: L("취소", "Cancel"))
        if alert.runModal() == .alertFirstButtonReturn { Task { await model.uninstall(); if !model.problem.isEmpty { show() } } }
    }

    // 창이 앞에 있을 때의 메뉴. 편집 메뉴가 있어야 ⌘V로 토큰을 붙여 넣을 수 있다
    private func mainMenu() {
        let bar = NSMenu()
        func menu(_ title: String, _ entries: [NSMenuItem]) {
            let holder = NSMenuItem(), inside = NSMenu(title: title)
            entries.forEach(inside.addItem)
            holder.submenu = inside
            bar.addItem(holder)
        }
        func entry(_ title: String, _ action: Selector, _ key: String = "", _ target: AnyObject? = nil) -> NSMenuItem {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
            item.target = target
            return item
        }
        menu("Tunneler", [entry(L("Tunneler에 관하여", "About Tunneler"), #selector(NSApplication.orderFrontStandardAboutPanel(_:))), .separator(),
                          entry(L("메뉴 막대에 표시", "Show in the menu bar"), #selector(toggleItem), "", self), .separator(),
                          entry(L("Tunneler 제거…", "Remove Tunneler…"), #selector(uninstall), "", self), .separator(),
                          entry(L("Tunneler 가리기", "Hide Tunneler"), #selector(NSApplication.hide(_:)), "h"),
                          entry(L("Tunneler 종료", "Quit Tunneler"), #selector(NSApplication.terminate(_:)), "q")])
        menu(L("편집", "Edit"), [entry(L("오려두기", "Cut"), #selector(NSText.cut(_:)), "x"), entry(L("복사", "Copy"), #selector(NSText.copy(_:)), "c"),
                                entry(L("붙여넣기", "Paste"), #selector(NSText.paste(_:)), "v"), entry(L("모두 선택", "Select All"), #selector(NSText.selectAll(_:)), "a")])
        menu(L("윈도우", "Window"), [entry(L("닫기", "Close"), #selector(NSWindow.performClose(_:)), "w"), entry(L("최소화", "Minimize"), #selector(NSWindow.performMiniaturize(_:)), "m")])
        NSApp.mainMenu = bar
    }
    @objc func validateMenuItem(_ entry: NSMenuItem) -> Bool {
        if entry.action == #selector(toggleItem) { entry.state = hidden ? .off : .on }
        return entry.action != #selector(uninstall) || !(model.busy || model.updating)
    }
}

@main enum Program {
    @MainActor static func main() {
        let arguments = CommandLine.arguments
        if arguments.count > 2, arguments[1] == "--admin" { Admin.child(Array(arguments.dropFirst(2))) }
        let delegate = Delegate()
        NSApplication.shared.delegate = delegate
        withExtendedLifetime(delegate) { NSApp.run() }
    }
}
