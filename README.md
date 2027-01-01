# Tunneler — 직접 운영하는 터널 서버

공유기나 방화벽 뒤에 있는 컴퓨터의 웹사이트, SSH, 게임 서버 등을 포트 개방 없이 인터넷에 공개합니다.
공개 IP가 있는 서버에 Tunneler를 설치하고, 공개할 컴퓨터에는 **클라이언트만** 설치합니다. 도메인과 포트는 모두 **웹 대시보드**에서 등록합니다.

## ✨ 주요 기능

-   **대시보드에서 관리하는 터널**: 터널을 만들면 설치 명령이 나옵니다. 클라이언트가 연결되면 경로를 추가하고, 저장하는 즉시 적용됩니다.
-   **네 가지 경로**
    -   **웹 주소**: 호스트명과 경로(정규식)별로 다른 서비스에 연결합니다. WebSocket, 자체 서명 HTTPS, Unix 소켓을 지원합니다.
    -   **TCP 포트 / UDP 포트**: SSH, 데이터베이스, 게임 서버 등
    -   **비공개 네트워크**: 공개하지 않고, 로그인한 컴퓨터만 내부망에 접속합니다.
-   **끊기지 않는 연결**: 클라이언트마다 연결 4개를 쓰고, 같은 터널을 최대 25대에서 함께 실행할 수 있습니다.
-   **로그인 접근 제어**: 경로마다 로그인을 요구하고, 들어올 사용자와 서비스 토큰을 정합니다.
-   **Cloudflare 도메인 연결**: 이름과 도메인만 고르면 DNS 레코드와 HTTPS 인증서까지 자동으로 준비됩니다.
-   **자동 HTTPS**: 등록한 도메인마다 인증서를 받아 적용하고 갱신합니다.
-   **TURN 서버**: 화상 통화 앱용 중계와 임시 인증 발급 API. Cloudflare TURN과 같은 형식입니다.
-   **접근 정책과 기록**: IP와 국가별 차단, 대시보드 허용 IP, 봇 차단, 허용 시간, 일/주/월 대역폭 한도, 실시간 로그, Prometheus 지표

## 🚀 작동 원리

```text
방문자 ── HTTPS / TCP / UDP ──> [서버 (공개 IP)] <══ WebSocket 연결 4개 ══ [클라이언트 (사설망)] ──> 내부 서비스
```

클라이언트가 서버로 먼저 연결하므로 공유기나 방화벽에서 포트를 열 필요가 없습니다. 서버는 들어온 요청에 맞는 경로를 찾아 클라이언트로 보내고, 클라이언트는 그 경로에 등록된 서비스에 연결합니다.

**전송 방식**: 클라이언트와 서버는 WebSocket(TLS)으로 통신합니다. QUIC도 같은 조건에서 비교했지만, Python 구현의 처리량이 손실 없는 회선에서 WebSocket의 1/4 이하여서 쓰지 않습니다. 대신 큰 전송 때문에 작은 요청이 늦어지지 않도록 보내는 순서를 조절합니다.

### 📂 폴더 구조

```
.
├─ server/                서버 프로그램과 대시보드(web/)
│  ├─ server.py  routes.py(경로)  access.py(로그인)  turn.py(TURN)
│  └─ cloudflare.py(DNS 연동)  geo.py(국가)  history.py(접속 기록)
├─ client/                클라이언트 프로그램(client.py)
│  ├─ install.sh install.ps1 run.py   대시보드가 안내하는 설치 명령이 내려받는 파일
│  ├─ tunneler-client service.sh      설치한 뒤 쓰는 관리 명령
│  └─ windows/                        Windows 프로그램과 설치 파일
├─ packaging/             .deb 패키지 (build_deb.sh로 만듭니다)
├─ site/                  설치 안내 페이지 (rhkr8521.github.io/Tunneler)
└─ tests/                 자동 테스트
```

## 🛠️ 설치 방법

### 요구사항

-   **서버**
    -   Ubuntu 20.04+ (24.04 권장), Debian 12+
    -   공개 포트: `80`, `443`, 터널링에 사용할 **TCP/UDP 포트 범위** (앱 포트 `8080`은 열지 않아도 됩니다)
    -   Python 3.8+, Nginx (자동 설치)
    -   서버 주소. DNS에 `tunnel.example.com` 같은 이름의 A 레코드를 만들어 서버를 가리키게 합니다. Cloudflare라면 프록시(주황 구름)는 끕니다.
    -   웹 주소는 설치한 뒤 대시보드에서 정합니다. [Cloudflare 도메인을 연결](#cloudflare-도메인-연결)하면 `원하는이름.example.com`의 DNS와 인증서가 자동으로 준비됩니다.
-   **클라이언트**
    -   systemd를 쓰는 Linux, macOS, Windows 10+ (64비트), Docker
    -   Python 3.8+ (Linux는 없으면 자동으로 설치, Windows는 필요 없음)

### 1. 서버 설치 (Ubuntu/Debian)

1.  **설치**: APT 저장소를 등록하고 서버를 설치합니다. 이후에는 `sudo apt upgrade`로 업데이트됩니다.

    ```bash
    sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server
    ```

    -   **주요 입력 항목**: 도메인, HTTPS 사용 여부, 관리자 아이디와 비밀번호, 포트 범위, 방화벽 설정

2.  **설치 확인**
    -   **대시보드 접속**: `http(s)://<도메인>/dashboard`
    -   **상태와 로그**: `sudo tunneler-server status`, `sudo tunneler-server logs`
    -   **헬스 체크**: `curl -fsS https://<도메인>/_health`

**HTTPS**: 설치할 때 HTTPS를 켜면, 대시보드에서 등록하는 호스트명마다 Let's Encrypt 인증서를 자동으로 받습니다. 보통 1분 안에 적용됩니다. 발급하지 못한 이유는 터널의 **경로** 화면에 나오고 매시간 다시 시도합니다. `*.dev.example.com` 같은 와일드카드 주소는 [Cloudflare에 연결한 도메인](#cloudflare-도메인-연결)에서만 자동으로 발급됩니다. 다른 도메인은 와일드카드 인증서를 직접 발급받아 `/etc/letsencrypt/live/<도메인>/`에 두고 `sudo dpkg-reconfigure tunneler-server`를 실행하면 적용됩니다.

**2.1.1 이하에서 올리기**: 3.0은 이전 버전의 설정과 클라이언트를 이어받지 않습니다. 업데이트하면 설정을 처음부터 다시 묻고, 모든 컴퓨터를 대시보드에서 만든 터널로 다시 연결해야 합니다.

<details>
<summary>스크립트 없이 APT 저장소를 직접 등록하기</summary>

```bash
sudo curl -fsSLo /usr/share/keyrings/tunneler-archive-keyring.gpg https://rhkr8521.github.io/Tunneler/tunneler-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/tunneler-archive-keyring.gpg] https://rhkr8521.github.io/Tunneler/repo stable main" | sudo tee /etc/apt/sources.list.d/tunneler.list
sudo apt update
sudo apt install tunneler-server
```

</details>

**소스로 설치**: 저장소를 내려받아 `sudo bash server/install_server.sh`를 실행하면 패키지를 직접 만들어 같은 방식으로 설치합니다.

### 2. 터널 만들기와 클라이언트 설치

1.  대시보드에서 **터널 > 터널 만들기**를 누르고 이름을 정합니다.
2.  운영체제를 고르고, 나온 명령을 공개할 컴퓨터에서 실행합니다. 토큰이 들어 있으니 명령을 다른 사람에게 보내지 마세요.

    ```bash
    curl -fsSL https://example.com/install.sh | sudo bash -s -- <토큰>
    ```

3.  화면에 연결되었다고 나오면 **경로 추가**를 누릅니다. 이후에는 클라이언트 컴퓨터를 건드릴 필요가 없습니다.

**Windows**는 명령 대신 프로그램으로 설치할 수 있습니다. 대시보드에서 `TunnelerSetup.exe`를 내려받아 실행하고, 열리는 창에 토큰을 붙여 넣으면 됩니다. 연결은 Windows 서비스가 맡으므로 창을 닫거나 로그아웃해도 유지됩니다. 상태 확인, 토큰 바꾸기, 중지는 시작 메뉴의 **Tunneler**에서 합니다. 설치 파일에 코드 서명이 없어 SmartScreen 경고가 나올 수 있습니다.

Ubuntu/Debian에서 APT로 관리하려면 대신 다음을 실행하고 토큰을 붙여 넣으세요.

```bash
sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- client
```

| 명령 | 하는 일 |
|---|---|
| `tunneler-client status` | 상태 보기 |
| `sudo tunneler-client logs` | 실시간 로그 |
| `sudo tunneler-client update` | 프로그램 업데이트 |
| `sudo tunneler-client service install <토큰>` | 다른 터널로 바꾸기 |
| `sudo tunneler-client service uninstall` | 제거 |

## ⚙️ 사용법

### Cloudflare 도메인 연결

`mydomain.net`이 Cloudflare에 있다면 한 번 연결해 두고 이름만 정하면 됩니다.

1.  대시보드의 **도메인**에서 Cloudflare API 토큰을 붙여 넣습니다. 토큰에는 **영역 · DNS · 편집** 권한이 필요합니다.
2.  터널에서 **경로 추가**를 누르고 이름에 `rb`, 도메인에 `mydomain.net`, 서비스에 `http://localhost:8888`을 입력합니다.
3.  `https://rb.mydomain.net`으로 접속합니다. 도메인마다 처음 한 번은 인증서를 받느라 1분쯤 걸리고, 그다음 주소부터는 바로 열립니다.

서버 도메인을 가리키는 CNAME을 만들고, 도메인 전체를 덮는 와일드카드 인증서를 DNS 인증으로 받습니다. 경로를 지우면 Tunneler가 만든 레코드만 지웁니다. 같은 이름의 레코드가 이미 있으면 바꾸지 않고 **경로** 화면에서 먼저 묻습니다. HTTPS는 서버를 설치할 때 켜 두어야 합니다.

### 다른 도메인 연결

Cloudflare에 없는 도메인은 경로를 추가할 때 **직접 입력**을 고르고 전체 주소(`shop.mydomain.net`)를 쓰세요. 그 도메인의 DNS에 서버 도메인을 가리키는 CNAME을 직접 추가해야 합니다.

### 로그인한 사람만 들어오게 하기

1.  **로그인** 메뉴에서 사용자를 추가합니다.
2.  경로를 추가하거나 수정할 때 **로그인한 사람만 들어올 수 있음**을 켜고 사용자를 고릅니다.

프로그램은 **서비스 토큰**을 만들어 `X-Tunneler-Client-Id`, `X-Tunneler-Client-Secret` 헤더로 보냅니다. 로그인한 사용자 이름은 `X-Tunneler-User` 헤더로 서비스에 전달됩니다.

### 국가별로 막거나 허용하기

**접근 정책**에서 정하면 모든 터널에 적용되고, 터널의 **사용량과 접근**에서 정하면 그 터널에만 전체 설정 대신 적용됩니다. 고른 국가를 막거나, 고른 국가만 허용할 수 있습니다.

-   웹, TCP, UDP, 비공개 네트워크에 모두 적용되고, 저장하면 해당 국가에서 열어 둔 연결도 끊깁니다. 대시보드 로그인과 TURN에는 적용되지 않습니다.
-   IP가 등록된 국가로 판단하므로 VPN을 쓰는 방문자는 VPN 서버의 국가로 보입니다. 사설 IP는 막지 않습니다.
-   국가 데이터는 [ip-location-db](https://github.com/sapics/ip-location-db)의 `geo-whois-asn-country`(CC0)입니다. 서버가 `cdn.jsdelivr.net`에서 일주일마다 내려받아 국가 표시와 차단에 씁니다. 방문자의 IP는 밖으로 보내지 않습니다.

### 접속자 보기와 IP 차단

터널의 **접속자**에서 지금 접속 중인 사람, 지난 접속 기록, 차단 목록을 봅니다. 웹 방문자는 마지막 요청 후 1분까지 접속 중으로 표시합니다. 모든 터널에서 막으려면 **접근 정책 > 차단한 IP**에 추가하세요.

### 대시보드 로그인 보호

서버에서 실행합니다.

```bash
sudo tunneler-server 2fa enable        # 2차 인증 켜기. 나온 QR 코드를 Google Authenticator로 스캔합니다
sudo tunneler-server 2fa disable       # 끄기. 휴대폰을 잃어버렸을 때도 씁니다
sudo tunneler-server blocked           # 차단한 IP 모두 보기
sudo tunneler-server unblock 203.0.113.7
```

-   대시보드 로그인에 5번 연속 실패한 IP는 풀어 줄 때까지 로그인할 수 없습니다. IPv6는 /64 대역으로 막습니다. 대시보드의 **접근 정책 > 대시보드 허용 IP**에서도 풀 수 있습니다.
-   `unblock`은 로그인 실패, 모든 터널, 터널별, 봇 차단을 한 번에 풉니다. 더 넓은 대역으로 막은 규칙은 지우지 않고 알려 줍니다.
-   2차 인증을 켜면 비밀번호만 쓰는 Basic 인증은 `/metrics`에서만 됩니다.

### 서비스에서 방문자의 IP 보기

-   **웹 주소**: `X-Forwarded-For`와 `X-Real-IP` 헤더로 항상 전달합니다.
-   **TCP 포트**: 경로에서 **접속자 IP를 서비스에 전달**을 켜면 PROXY protocol v1로 전달합니다. 서비스에서도 켜야 합니다. nginx라면 `listen 8443 ssl proxy_protocol;`처럼 설정합니다. SSH처럼 지원하지 않는 서비스에서 켜면 접속이 안 됩니다.
-   **UDP 포트**: 전달하지 않습니다. 대시보드의 접속 기록에서 확인하세요.

### 비공개 네트워크에 접속하기

경로 종류를 **비공개 네트워크**로 정하고 `192.168.0.0/24`처럼 범위를 등록합니다. 접속할 컴퓨터(Linux, macOS)에서는 다음을 실행합니다. TCP만 지원합니다.

```bash
curl -fsSL https://example.com/install.sh | sudo bash -s -- --no-service
tunneler-client access login https://example.com
tunneler-client access tcp https://example.com 192.168.0.10:22 --listen 127.0.0.1:2222   # 포트 하나
tunneler-client access socks https://example.com                                         # SOCKS5 프록시
```

### TURN 서버

서버에서 한 번 켜고, 대시보드의 **TURN**에서 키를 만듭니다. 중계는 [coturn](https://github.com/coturn/coturn)이 맡습니다.

```bash
sudo tunneler-server turn enable
```

공유기의 포트 포워딩이나 클라우드 보안 그룹에서 TCP·UDP 3478, TCP 5349, UDP 49160-50159를 서버로 열어야 합니다. 3478 포트를 다른 프로그램이 쓰고 있으면 빈 포트를 골라 알려 주며, `turn enable --port 포트`로 직접 정할 수도 있습니다. 대시보드의 **이 브라우저에서 시험**으로 확인하세요. TLS(5349)는 서버에 HTTPS 인증서가 있을 때만 켜집니다.

서버가 공유기나 클라우드 NAT 뒤에 있으면 `--external-ip 공인IP`를 붙입니다. 도메인을 Cloudflare 프록시로 쓰고 있다면 프록시를 끈 이름을 따로 만들어 `--host turn.example.com`으로 지정하세요. 프록시는 TURN을 통과시키지 않습니다.

앱 서버에서 임시 인증을 발급받아 브라우저의 `RTCPeerConnection`에 `iceServers`를 그대로 넣습니다.

```bash
curl https://example.com/v1/turn/keys/<키 ID>/credentials/generate-ice-servers \
  -H "Authorization: Bearer <API 토큰>" -H "Content-Type: application/json" \
  -d '{"ttl": 86400, "customIdentifier": "user-1"}'
```

인증은 최대 48시간 유효합니다. `POST /v1/turn/keys/<키 ID>/credentials/<사용자 이름>/revoke`로 폐기하면 열려 있는 중계도 바로 끊깁니다. 서버 내부망 주소로는 중계하지 않습니다.

### 상태 지표

`/metrics`에서 Prometheus 형식으로 읽습니다. 관리자 계정으로 Basic 인증을 사용합니다.

## ⚙️ 서버 설정 변경 및 재설정 (Reconfigure)

- **설치할 때 입력한 도메인, 비밀번호, 포트 범위 등을 바꿉니다. 터널과 접근 정책은 그대로 유지되며 대시보드에서 바꿉니다.**

    ```bash
    # 서버 설정 재구성
    sudo dpkg-reconfigure tunneler-server
    ```

### 고급 설정

`/etc/default/tunneler-server`에 추가하고 `sudo tunneler-server restart`로 적용합니다. 업데이트해도 유지됩니다.

| 이름 | 기본값 | 설명 |
|---|---|---|
| `PUBLIC_URL` | 접속한 주소 | 설치 명령과 로그인 화면에 쓸 서버 주소. 예: `https://example.com` |
| `TRUSTED_PROXIES` | `loopback,cloudflare` | 방문자 IP를 `X-Forwarded-For`에서 읽어도 되는 프록시. 기본값은 이 서버의 nginx와 Cloudflare입니다. 다른 프록시를 앞에 둘 때 그 주소를 쉼표로 덧붙입니다. |
| `REQUEST_TIMEOUT` | `60` | 로컬 웹 서버가 아무 데이터도 보내지 않을 때 기다리는 시간(초) |
| `HISTORY_RETENTION_DAYS` | `90` | 접속 기록 보관 기간(일) |
| `GEO_SOURCE` | | `off`로 두면 국가 데이터를 내려받지 않습니다. 국가 표시와 국가별 제한을 쓸 수 없습니다. |

## 🗑️ 제거 방법

-   **Ubuntu/Debian Server**: `sudo apt remove tunneler-server` (설정과 터널 유지) 또는 `sudo apt purge tunneler-server` (모두 삭제)
-   **클라이언트**: `sudo tunneler-client service uninstall`. APT로 설치했다면 이어서 `sudo apt purge tunneler-client`
-   **Windows 클라이언트**: **설정 > 앱 > 설치된 앱**에서 Tunneler를 제거합니다. 토큰과 로그도 함께 지워집니다.

## 💡 트러블슈팅

-   **클라이언트가 대시보드에 안 보일 때**: 클라이언트 로그에서 `[ERR]`나 `[WARN]` 줄을 확인하세요. 대시보드의 **거부된 연결**에도 이유가 나옵니다.
-   **포트가 안 열릴 때**: 클라우드/호스팅 방화벽에서 설치 시 입력한 TCP/UDP 포트 범위를 허용했는지 확인하세요.
-   **웹 주소가 403/404/502**: `403`은 IP, 국가, 봇, 시간 제한, `404`는 맞는 경로가 없음, `502`는 클라이언트가 서비스에 연결하지 못했음을 뜻합니다. 자세한 이유는 터널의 **실시간 로그**에 나옵니다.
-   **Cockpit에 로그인하면 바로 연결이 끊길 때**: Cockpit이 모르는 주소의 웹소켓을 403으로 거부하는 것입니다. 경로의 서비스를 `https://localhost:9090`으로 바꾸고 **추가 설정**에서 인증서 검사를 끄세요. `http`로 두려면 Cockpit 컴퓨터의 `/etc/cockpit/cockpit.conf`에서 `[WebService]` 아래에 `ProtocolHeader = X-Forwarded-Proto`를 넣고 `sudo systemctl restart cockpit`을 실행하세요.
-   **HTTPS가 적용되지 않을 때**: **경로** 화면의 안내를 확인하세요. 자세한 기록은 `/etc/tunneler/domains.log`에 있습니다.

## 🔒 보안 권장사항

-   대시보드는 HTTPS로 사용하고, 2차 인증을 켜세요. 가능하면 **대시보드 허용 IP**도 설정하세요.
-   터널마다 토큰이 다릅니다. 유출이 의심되면 터널 개요에서 **토큰 교체**를 고르세요.
-   관리 화면처럼 공개하면 안 되는 웹 주소에는 로그인을 요구하세요.

## 🧪 개발

```bash
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/python -m pytest -n 8 tests
packaging/build_deb.sh server 0.0.1   # dist/에 .deb를 만듭니다
```

### 배포

1.  [CHANGELOG.md](CHANGELOG.md)에 `## 3.0.0`처럼 새 버전의 내용을 적고 `main`에 합칩니다.
2.  태그를 올립니다: `git tag v3.0.0 && git push origin v3.0.0`

나머지는 자동입니다. 테스트를 통과하면 APT 저장소와 [설치 페이지](https://rhkr8521.github.io/Tunneler/), GitHub Release를 차례로 배포하고, 마지막에 공개된 주소에서 실제로 설치해 확인합니다. 도중에 실패하면 Actions에서 실패한 작업만 다시 실행하면 됩니다. 이미 배포한 버전보다 낮거나 같은 태그는 시작할 때 거부합니다.

Windows 설치 파일은 [windows.yml](.github/workflows/windows.yml)이 만듭니다. 인터넷이 막힌 서버라면 `TunnelerSetup.exe`를 `/var/lib/tunneler/`에 넣어 두면 대시보드가 그 파일을 내려줍니다.

---

## 라이선스 (License)

이 프로젝트는 다음과 같은 오픈소스 라이브러리를 사용하고 있습니다. 각 라이브러리의 라이선스 조항을 준수하기 위해 아래에 해당 라이선스 원문을 포함합니다.

### Apache License 2.0

`aiohttp`와 그 의존성 라이브러리인 `yarl`, `multidict`, `frozenlist` 등은 Apache License 2.0을 따릅니다.

<details>
<summary>Apache License 2.0 전문 보기</summary>

```
   Copyright 2024 Your Name or Company Name

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0)

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

</details>

### MIT License

`aiohttp`의 의존성 라이브러리인 `attrs`는 MIT License를 따릅니다.

<details>
<summary>MIT License 전문 보기</summary>

```
Copyright (c) 2015-present Hynek Schlawack

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
</details>
