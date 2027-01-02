// 시험할 때만 함께 빌드한다 (-D TEST). 창이 부르는 것과 같은 동작을 차례로 실행하고, 화면을 그림으로 남긴다.
import AppKit
import SwiftUI

@MainActor enum Drive {
    static let environment = ProcessInfo.processInfo.environment

    static func fail(_ why: String) -> Never {
        print("FAIL", why); fflush(stdout); exit(1)
    }

    static func until(_ what: String, _ model: Model, _ ready: () -> Bool) async {
        for _ in 0..<200 {
            model.refresh()
            if ready() { print("ok", what); fflush(stdout); return }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        fail("\(what): \(model.view) \(model.problem)")
    }

    static func shot(_ name: String, _ model: Model, dark: Bool = false) {
        let host = NSHostingView(rootView: Main(model: model))
        let window = NSWindow(contentRect: .zero, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.contentView = host
        window.setContentSize(host.fittingSize)
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        guard let image = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fail("shot") }
        host.cacheDisplay(in: host.bounds, to: image)
        try! image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: environment["TEST_SHOTS"]! + "/\(name).png"))
    }

    static func run(_ app: Delegate) async {
        if environment["TEST_SHOTS"] != nil {
            func model(_ view: Model.View, _ change: (Model) -> Void = { _ in }) -> Model { let m = Model(); m.view = view; m.newest = m.version; change(m); return m }
            let on = Model.View(phase: .on, name: L("집 서버", "Home server"), server: "https://tunnel.example.com", links: 4)
            shot("form", model(.init()))
            shot("on", model(on) { $0.newest = "99.0.0" })
            shot("on-dark", model(on), dark: true)
            shot("bad", model(.init(phase: .bad, detail: L("서버가 이 토큰을 거부했습니다.", "The server refused this token."), server: on.server)))
            shot("off", model(.init(phase: .off, name: on.name, server: on.server, automatic: false)))
            shot("update", model(on) { $0.newest = "99.0.0"; $0.updating = true; $0.percent = 42 })
            shot("problem", model(.init()) { $0.problem = L("토큰이 올바르지 않습니다. 전체를 복사했는지 확인하세요.", "This is not a valid token. Check that you copied all of it.") })
            exit(0)
        }
        guard let token = environment["TEST_TOKEN"] else { return }
        let model = app.model
        func check(_ what: String, _ good: Bool) { if good { print("ok", what) } else { fail("\(what): \(model.view) \(model.problem)") } }
        await model.connect("nonsense")
        check("bad token is explained", !model.problem.isEmpty && !model.configured)
        await model.connect("curl https://example.com/install.sh | sudo bash -s -- \(token)")
        await until("connected", model) { model.view.phase == .on && model.view.links == 4 }
        check("form is closed", !model.editing && model.problem.isEmpty && model.view.automatic)
        await model.setAutomatic(false)
        check("automatic off keeps the link", !model.view.automatic && model.view.phase == .on)
        await model.stop()
        await until("stopped", model) { model.view.phase == .off }
        await model.start()
        await until("started again", model) { model.view.phase == .on && !model.view.automatic }
        await model.setAutomatic(true)
        check("automatic on", model.view.automatic && model.view.phase == .on)
        await model.look()
        check("latest version", !model.newest.isEmpty)
        print("DONE"); fflush(stdout); exit(0)
    }
}
