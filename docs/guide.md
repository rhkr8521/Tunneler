# 사용 설명서

처음이라면 [빠른 시작](../README.md#빠른-시작)부터 보세요. 아래 예시에서 `tunnel.example.com`은 서버 주소, `example.com`은 웹 주소에 쓸 도메인입니다.

**설치와 연결** · [서버 설치](#서버-설치) · [클라이언트 설치](#클라이언트-설치)<br>
**주소** · [Cloudflare 도메인 연결](#cloudflare-도메인-연결) · [다른 도메인 연결](#다른-도메인-연결) · [HTTPS](#https) · [TCP와 UDP 포트](#tcp와-udp-포트) · [비공개 네트워크](#비공개-네트워크에-접속하기)<br>
**접근 제어** · [로그인 요구](#로그인한-사람만-들어오게-하기) · [국가별 제한](#국가별로-막거나-허용하기) · [접속자와 IP 차단](#접속자-보기와-ip-차단) · [통계](#통계-보기) · [대시보드 보호](#대시보드-로그인-보호)<br>
**그 밖에** · [방문자 IP 전달](#서비스에서-방문자의-ip-보기) · [TURN 서버](#turn-서버) · [서버 여러 대](#서버-여러-대로-나눠-받기) · [상태 지표](#상태-지표) · [서버 설정](#서버-설정-바꾸기) · [문제 해결](#문제-해결) · [제거](#제거)

## 서버 설치

| 필요한 것 | 내용 |
|---|---|
| 운영체제 | Ubuntu 22.04+ (24.04 권장), Debian 12+. Ubuntu 20.04에서도 동작하지만 Python이 오래되어 일부 보안 수정을 받을 수 없습니다. |
| 공개 포트 | TCP `80`, `443`과 터널에 쓸 TCP·UDP 포트 범위. 앱 포트 `8080`은 열지 않아도 됩니다. |
| 서버 주소 | `tunnel.example.com` 같은 이름의 A 레코드. Cloudflare라면 프록시(주황 구름)를 끕니다. |

```bash
sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server
```

APT 저장소를 등록하고 서버를 설치합니다. 서버 주소, HTTPS, 관리자 계정, 포트 범위, 방화벽을 차례로 묻습니다. Python과 nginx는 자동으로 설치됩니다.

<details>
<summary>스크립트 없이 APT 저장소를 직접 등록하기</summary>

```bash
sudo curl -fsSLo /usr/share/keyrings/tunneler-archive-keyring.gpg https://rhkr8521.github.io/Tunneler/tunneler-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/tunneler-archive-keyring.gpg] https://rhkr8521.github.io/Tunneler/repo stable main" | sudo tee /etc/apt/sources.list.d/tunneler.list
sudo apt update
sudo apt install tunneler-server
```

</details>

<details>
<summary>소스로 설치하기</summary>

저장소를 내려받아 `sudo bash server/install_server.sh`를 실행하면 패키지를 직접 만들어 같은 방식으로 설치합니다.

</details>

> [!WARNING]
> **2.1.1 이하에서 업데이트하면 기존 터널이 끊깁니다.** 3.0부터는 이전 버전의 설정과 클라이언트를 이어받지 않습니다. 서버는 설정을 처음부터 다시 묻고, 모든 컴퓨터를 대시보드에서 만든 터널로 다시 연결해야 합니다.

## 클라이언트 설치

대시보드에서 터널을 만들면 운영체제별 설치 명령이 나옵니다. 명령에는 토큰이 들어 있으니 다른 사람에게 보내지 마세요. 컴퓨터를 다시 켜도 자동으로 연결됩니다.

**Linux**

```bash
curl -fsSL https://tunnel.example.com/install.sh | sudo bash -s -- <토큰>
```

systemd를 쓰는 배포판이어야 합니다. Python 3.8 이상이 필요하고, 없으면 자동으로 설치합니다.

**Windows 10 이상(64비트)**

대시보드나 [설치 페이지](https://rhkr8521.github.io/Tunneler/)에서 `TunnelerSetup.exe`를 내려받아 실행하고, 열리는 창에 토큰을 붙여 넣습니다. 연결은 Windows 서비스가 맡으므로 창을 닫거나 로그아웃해도 유지됩니다. 상태 확인, 토큰 바꾸기, 중지, 업데이트는 시작 메뉴의 **Tunneler**에서 합니다. 창을 열면 새 버전이 있는지 GitHub에서 확인하고, **업데이트**를 눌렀을 때만 설치합니다. 설치 파일에 코드 서명이 없어 SmartScreen 경고가 나올 수 있습니다.

**macOS 13 이상(Apple 칩, Intel)**

대시보드나 [설치 페이지](https://rhkr8521.github.io/Tunneler/)에서 `Tunneler.pkg`를 내려받아 설치하고, 열리는 창에 토큰을 붙여 넣습니다. 연결은 macOS 서비스가 맡으므로 창을 닫거나 로그아웃해도 유지되고, Mac을 켜면 로그인하기 전에 연결됩니다. 메뉴 막대의 아이콘에서 상태를 보고 중지할 수 있습니다.

- 코드 서명이 없어 처음에는 열리지 않습니다. **시스템 설정 > 개인정보 보호 및 보안 > 그래도 열기**를 누르세요.
- 연결, 중지, 업데이트처럼 시스템을 바꿀 때는 Mac의 관리자 암호를 묻습니다.
- 화면 없이 쓰는 Mac에서는 Linux와 같은 명령으로 설치할 수 있습니다. 이때는 Python 3.8 이상이 필요합니다(`xcode-select --install`). 나중에 `Tunneler.pkg`를 설치하면 토큰을 이어받습니다.
- 터미널에서는 `tunneler-client status`, `sudo tunneler-client logs`처럼 Linux와 같은 명령을 씁니다.

**Docker**

대시보드의 **Docker** 탭에 나오는 명령을 실행합니다.

**Ubuntu, Debian에서 APT로 관리하기**

설치한 뒤 토큰을 물으면 붙여 넣습니다.

```bash
sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- client
```

**여러 대에서 같은 터널 실행하기**

같은 명령을 다른 컴퓨터에서도 실행하면 요청을 나눠 처리하고, 한 대가 꺼져도 나머지가 이어받습니다. 최대 25대까지 됩니다.

## Cloudflare 도메인 연결

`example.com`이 Cloudflare에 있다면 한 번 연결해 두고 이름만 정하면 됩니다.

1. 대시보드의 **도메인**에서 Cloudflare API 토큰을 붙여 넣습니다. 토큰에는 **영역 · DNS · 편집** 권한이 필요합니다.
2. 터널에서 **경로 추가**를 누르고 이름에 `rb`, 도메인에 `example.com`, 서비스에 `http://localhost:8888`을 입력합니다.
3. `https://rb.example.com`으로 접속합니다. 도메인마다 처음 한 번은 인증서를 받느라 1분쯤 걸리고, 그다음 주소부터는 바로 열립니다.

서버 도메인을 가리키는 CNAME을 만들고, 도메인 전체를 덮는 와일드카드 인증서를 DNS 인증으로 받습니다. 경로를 지우면 Tunneler가 만든 레코드만 지웁니다. 같은 이름의 레코드가 이미 있으면 바꾸지 않고 **경로** 화면에서 먼저 묻습니다. HTTPS는 서버를 설치할 때 켜 두어야 합니다.

## 다른 도메인 연결

Cloudflare에 없는 도메인은 경로를 추가할 때 **직접 입력**을 고르고 전체 주소(`shop.example.com`)를 쓰세요. 그 도메인의 DNS에 서버 도메인을 가리키는 CNAME을 직접 추가해야 합니다.

## HTTPS

서버를 설치할 때 HTTPS를 켜면, 대시보드에서 등록하는 주소마다 Let's Encrypt 인증서를 자동으로 받습니다. 보통 1분 안에 적용됩니다. 발급하지 못한 이유는 터널의 **경로** 화면에 나오고 매시간 다시 시도합니다.

`*.dev.example.com` 같은 와일드카드 주소는 [Cloudflare에 연결한 도메인](#cloudflare-도메인-연결)에서만 자동으로 발급됩니다. 다른 도메인은 와일드카드 인증서를 직접 발급받아 `/etc/letsencrypt/live/<도메인>/`에 두고 `sudo dpkg-reconfigure tunneler-server`를 실행하면 적용됩니다.

## TCP와 UDP 포트

경로 종류를 **TCP 포트**나 **UDP 포트**로 정하면 `tunnel.example.com:20000`처럼 접속합니다.

- 이름이 아니라 **포트로 구분합니다.** 서버를 가리키는 이름이면 `tunnel.example.com`과 `photo.example.com` 중 어느 쪽으로 접속해도 20000번은 같은 서비스입니다.
- Cloudflare 프록시(주황 구름)를 켠 이름으로는 접속할 수 없습니다. **DNS 전용**으로 두세요.

## 비공개 네트워크에 접속하기

경로 종류를 **비공개 네트워크**로 정하고 `192.168.0.0/24`처럼 범위를 등록합니다. 접속할 컴퓨터(Linux, macOS)에서는 다음을 실행합니다. TCP만 지원합니다.

```bash
curl -fsSL https://tunnel.example.com/install.sh | sudo bash -s -- --no-service
tunneler-client access login https://tunnel.example.com
tunneler-client access tcp https://tunnel.example.com 192.168.0.10:22 --listen 127.0.0.1:2222   # 포트 하나
tunneler-client access socks https://tunnel.example.com                                         # SOCKS5 프록시
```

## 로그인한 사람만 들어오게 하기

1. **로그인** 메뉴에서 사용자를 추가합니다.
2. 경로를 추가하거나 수정할 때 **로그인한 사람만 들어올 수 있음**을 켜고 사용자를 고릅니다.

프로그램은 **서비스 토큰**을 만들어 `X-Tunneler-Client-Id`, `X-Tunneler-Client-Secret` 헤더로 보냅니다. 로그인한 사용자 이름은 `X-Tunneler-User` 헤더로 서비스에 전달됩니다.

경로 칸에 `^/admin`처럼 적으면 그 경로에만 로그인을 요구합니다. 로그인을 건 경로는 `/Admin`처럼 대소문자를 바꿔 열어도 로그인을 요구합니다. 관리 화면은 경로 칸을 비우고 주소 전체에 로그인을 거는 것이 더 안전합니다.

## 국가별로 막거나 허용하기

**접근 정책**에서 정하면 모든 터널에 적용되고, 터널의 **사용량과 접근**에서 정하면 그 터널에만 전체 설정 대신 적용됩니다. 고른 국가를 막거나, 고른 국가만 허용할 수 있습니다.

- 웹, TCP, UDP, 비공개 네트워크에 모두 적용되고, 저장하면 해당 국가에서 열어 둔 연결도 끊깁니다. 대시보드 로그인과 TURN에는 적용되지 않습니다.
- IP가 등록된 국가로 판단하므로 VPN을 쓰는 방문자는 VPN 서버의 국가로 보입니다. 사설 IP는 막지 않습니다.
- 국가 데이터는 [ip-location-db](https://github.com/sapics/ip-location-db)의 `geo-whois-asn-country`(CC0)입니다. 서버가 `cdn.jsdelivr.net`에서 일주일마다 내려받아 국가 표시와 차단에 씁니다. 방문자의 IP는 밖으로 보내지 않습니다.

## 접속자 보기와 IP 차단

터널의 **접속자**에서 지금 접속 중인 사람, 지난 접속 기록, 차단 목록을 봅니다. 위쪽 메뉴의 **접속 기록**에서는 모든 터널의 기록을 달력으로 봅니다. 날짜를 누르면 그날 접속한 IP, 국가, 터널, 시간이 나오고, IP나 국가로 검색하면 접속한 날만 표시됩니다. 웹 방문자는 마지막 요청 후 1분까지 접속 중으로 표시합니다. 모든 터널에서 막으려면 **접근 정책 > 차단한 IP**에 추가하세요.

## 통계 보기

위쪽 메뉴의 **통계**에서 최근 7일, 30일, 90일의 접속과 사용량을 봅니다. 터널을 고르면 그 터널만 나옵니다. 이전 기간과의 비교는 그만큼 오래된 기록이 있을 때만 표시합니다. 접속 기록은 90일만 보관하므로, 90일을 고르면 접속한 IP와 접속 횟수는 비교하지 않습니다. 시간대별 접속은 3.4.0부터 기록합니다.

TURN 키를 만들었거나 TURN을 켰다면 **TURN** 탭에서 날짜별, 키별 중계 사용량을 봅니다. 대시보드에서 시험한 사용량은 빼고 셉니다.

## 대시보드 로그인 보호

서버에서 실행합니다.

```bash
sudo tunneler-server 2fa enable        # 2차 인증 켜기. 나온 QR 코드를 Google Authenticator로 스캔합니다
sudo tunneler-server 2fa disable       # 끄기. 휴대폰을 잃어버렸을 때도 씁니다
sudo tunneler-server blocked           # 차단한 IP 모두 보기
sudo tunneler-server unblock 203.0.113.7
```

- 대시보드 로그인에 5번 연속 실패한 IP는 풀어 줄 때까지 로그인할 수 없습니다. IPv6는 /64 대역으로 막습니다. 대시보드의 **접근 정책 > 대시보드 허용 IP**에서도 풀 수 있습니다.
- `unblock`은 로그인 실패, 모든 터널, 터널별, 봇 차단을 한 번에 풉니다. 더 넓은 대역으로 막은 규칙은 지우지 않고 알려 줍니다.
- **접근 정책 > 로그인 기록**에 대시보드 로그인의 성공과 실패가 시각, IP, 국가, 기기와 함께 남습니다. 입력한 아이디와 Basic 인증의 성공은 남기지 않습니다. 접속 기록과 같은 기간 동안, 성공과 실패를 각각 5,000개까지 보관합니다.
- 2차 인증을 켜면 비밀번호만 쓰는 Basic 인증은 `/metrics`에서만 됩니다.
- 로그인은 로그인한 네트워크에서만 통합니다. Wi-Fi에서 LTE로 바뀌면 페이지를 새로 고칠 때 비밀번호를 묻지 않고 다시 들어갑니다.
- 웹 앱은 TCP 포트보다 저마다 다른 웹 주소로 공개하는 것이 안전합니다. 브라우저는 같은 이름의 다른 포트에도 쿠키를 보냅니다.
- 한 IP가 동시에 열 수 있는 웹 요청과 웹소켓은 256개입니다. 더 필요하면 `/etc/default/tunneler-server`에 `MAX_REQUESTS_PER_IP`를 적고 서버를 다시 시작하세요.

## 이상이 생기면 알림 받기

대시보드의 **알림 > 받을 곳 > 추가**에서 슬랙, 디스코드, 이메일을 등록하고 **시험 보내기**로 확인하세요. 받을 곳마다 모든 알림, 주의와 심각, 심각한 것만 중에서 고릅니다.

| 받을 곳 | 넣을 것 |
|---|---|
| 슬랙 | 슬랙 앱 설정의 **Incoming Webhooks**에서 만든 주소 |
| 디스코드 | **채널 편집 > 연동 > 웹후크**에서 만든 주소 |
| 이메일 | 메일을 보낼 SMTP 서버, 포트, 계정, 비밀번호. 포트는 보통 587이나 465입니다 |

- **Gmail**: 서버는 `smtp.gmail.com`, 포트는 587이고, 계정 비밀번호 대신 앱 비밀번호를 넣습니다.
- **직접 운영하는 메일 서버(시놀로지 등)**: SMTP 인증과 TLS를 켜고, Tunneler 서버에서 그 포트에 접속할 수 있어야 합니다. SMTP 서버에는 인증서에 있는 이름을 넣으세요. 자체 서명 인증서는 쓸 수 없습니다. 계정이 메일 주소가 아니라면 **보내는 주소**도 넣습니다.

**알림 > 감지할 문제**에서 항목마다 켜고 끄거나 기준을 바꿉니다.

| 종류 | 감지하는 것 |
|---|---|
| 연결 | 터널 끊김, 서비스 무응답, 다른 서버 무응답, 인증서 발급·갱신 실패 |
| 보안 | 처음 보는 곳에서 대시보드 로그인, 로그인에 5번 실패한 IP 차단, 잘못된 토큰으로 연결 시도 |
| 트래픽 | 접속이나 전송량 급증, 오류 응답 증가, 사용량 한도 임박 |
| 서버 상태 | 디스크 부족, 서버가 꺼졌다 켜짐, 새 버전 |

- 같은 문제는 한 번 알리고, 해결되면 한 번 더 알립니다. 대시보드에서 직접 끊은 터널은 알리지 않습니다.
- 서버가 한 대뿐이면 그 서버가 꺼져 있는 동안에는 알릴 수 없습니다. 다시 켜지면 얼마나 꺼져 있었는지 알립니다. 여러 대면 남은 서버가 알립니다.
- 서비스 무응답은 방문자가 접속했을 때 알 수 있습니다. 아무도 접속하지 않는 동안에는 감지하지 못합니다.
- 접속과 전송량 급증은 지난 14일의 같은 시간대와 비교합니다. 처음 며칠은 기록만 모으고, 접속이 아주 적은 터널은 알리지 않습니다.
- 한 곳에 한 시간에 30번까지 보냅니다. 보내지 못한 알림은 몇 번 더 시도하고, 이유를 **받을 곳**에 표시합니다.

## 서비스에서 방문자의 IP 보기

- **웹 주소**: `X-Forwarded-For`와 `X-Real-IP` 헤더로 항상 전달합니다.
- **TCP 포트**: 경로에서 **접속자 IP를 서비스에 전달**을 켜면 PROXY protocol v1로 전달합니다. 서비스에서도 켜야 합니다. nginx라면 `listen 8443 ssl proxy_protocol;`처럼 설정합니다. SSH처럼 지원하지 않는 서비스에서 켜면 접속이 안 됩니다.
- **UDP 포트**: 전달하지 않습니다. 대시보드의 접속 기록에서 확인하세요.

## TURN 서버

서버에서 한 번 켜고, 대시보드의 **TURN**에서 키를 만듭니다. 중계는 [coturn](https://github.com/coturn/coturn)이 맡습니다.

```bash
sudo tunneler-server turn enable
```

서버의 방화벽, 서버 업체의 방화벽(보안 그룹), 공유기에서 TCP·UDP 3478, TCP 5349, UDP 49160-50159를 열어야 합니다. 이 포트를 다른 프로그램이 쓰고 있으면 `turn enable`이 빈 포트를 골라 알려 줍니다. 직접 정하려면 `--port 포트`를 붙이세요. 대시보드의 **이 브라우저에서 시험**으로 확인하세요. TLS(5349)는 서버에 HTTPS 인증서가 있을 때만 켜집니다.

서버가 공유기나 클라우드 NAT 뒤에 있으면 `--external-ip 공인IP`를 붙입니다. 도메인을 Cloudflare 프록시로 쓰고 있다면 프록시를 끈 이름을 따로 만들어 `--host turn.example.com`으로 지정하세요. 프록시는 TURN을 통과시키지 않습니다.

앱 서버에서 임시 인증을 발급받아 브라우저의 `RTCPeerConnection`에 `iceServers`를 그대로 넣습니다.

```bash
curl https://tunnel.example.com/v1/turn/keys/<키 ID>/credentials/generate-ice-servers \
  -H "Authorization: Bearer <API 토큰>" -H "Content-Type: application/json" \
  -d '{"ttl": 86400, "customIdentifier": "user-1"}'
```

인증은 최대 48시간 유효합니다. `POST /v1/turn/keys/<키 ID>/credentials/<사용자 이름>/revoke`로 폐기하면 열려 있는 중계도 바로 끊깁니다. 서버 내부망 주소로는 중계하지 않습니다.

서버가 여러 대이고 두 대 이상에서 TURN을 켰다면 `iceServers`에 다른 서버의 주소도 함께 들어갑니다(방문자를 받는 서버 중 두 대까지). 한 대가 꺼져 있어도 브라우저가 남은 서버로 바로 연결합니다. 중계하던 서버가 꺼지면 그 통화는 끊기므로, 앱에서 `restartIce()`로 다시 연결하세요. 폐기한 인증은 그때 꺼져 있던 서버에도 다시 켜진 뒤 전달합니다.

## 서버 여러 대로 나눠 받기

서버를 늘리면 방문자를 나눠 받고, 한 대가 꺼져도 다른 서버로 이어집니다. 모든 서버가 `tunnel.example.com` 이름을 함께 쓰므로 웹 주소와 토큰은 그대로입니다.

| 필요한 것 | 내용 |
|---|---|
| 새 서버 | 공개 IP가 있는 Ubuntu 22.04+ 또는 Debian 12+. 지금 서버와 다른 업체나 지역이 좋습니다. 같은 곳에 두면 함께 멈출 수 있습니다. |
| Cloudflare | 서버 도메인이 대시보드의 **도메인**에 연결되어 있어야 하고, 프록시(주황 구름)는 꺼 둡니다. API 토큰에 **클라이언트 IP 주소 필터링**을 걸어 두었다면 새 서버의 IP도 추가합니다. |
| 버전 | 지금 서버와 연결한 컴퓨터가 모두 4.0 이상이어야 합니다. |

1. 대시보드의 **서버**에서 **서버 추가**를 누르고 이름과 주소(예: `tunnel-2.example.com`)를 정합니다.
2. 나온 명령을 새 서버에서 실행합니다. 한 시간 안에 한 번만 쓸 수 있습니다.
3. 새 서버의 방화벽에서 TCP `80`, `443`과 TCP·UDP 포트 범위를 엽니다. 막힌 포트는 화면에 나옵니다.
4. 모두 **확인됨**이 되면 **트래픽 받기 시작**을 누릅니다.

**트래픽 방식**에서 모든 서버가 나눠 받을지, 한 대만 받고 나머지는 예비로 둘지 고릅니다. DNS로 나누기 때문에 정확히 똑같이 나뉘지는 않습니다.

### 한 대가 꺼졌을 때

- 다른 서버와 연결한 컴퓨터가 모두 연결하지 못하면 30초쯤 뒤 DNS에서 뺍니다. 방문자의 DNS가 바뀌는 데 1~몇 분이 더 걸릴 수 있습니다.
- 꺼진 서버로 열려 있던 연결은 끊깁니다. SSH나 게임은 다시 접속해야 합니다.
- 메인 서버가 꺼져도 터널은 계속 동작합니다. 설정을 바꾸려면 대시보드의 **서버**에서 다른 서버를 메인으로 바꾸거나, 그 서버에서 `sudo tunneler-server promote`를 실행하세요.
- 꺼졌던 서버가 돌아오면 새 메인의 설정을 받습니다. 가지고 있던 설정은 따로 보관합니다.

### 알아 둘 점

- 모든 서버가 터널과 Cloudflare 토큰을 함께 가집니다. 한 대가 뚫리면 모두 위험하니 믿을 수 있는 서버만 추가하세요. 대시보드에서 **삭제**하면 그 서버의 설정과 토큰을 지우고 서버끼리 쓰는 키를 바꿉니다.
- 삭제한 서버에는 웹 주소의 인증서와 접속 기록이 남습니다. 서버를 반납하거나 다른 사람에게 넘기기 전에 그 서버에서 `sudo apt purge tunneler-server`를 실행하고, `sudo certbot certificates`에 나온 인증서를 `sudo certbot delete --cert-name 이름`으로 지우세요.
- 꺼져 있는 서버를 삭제하면 그 서버 안의 토큰은 지울 수 없습니다. 그 서버를 더 이상 믿을 수 없다면 Cloudflare 토큰과 터널 토큰을 교체하세요.
- 인증서는 서버마다 따로 받습니다. 개인 키를 서버끼리 주고받지 않습니다.
- TURN은 서버마다 `sudo tunneler-server turn enable`로 켭니다. 켠 서버끼리는 인증을 함께 씁니다.
- 서버 주소와 포트 범위는 서버가 한 대일 때만 바꿀 수 있습니다.

## 상태 지표

`/metrics`에서 Prometheus 형식으로 읽습니다. 관리자 계정으로 Basic 인증을 사용합니다. 대시보드에 로그인한 브라우저로는 열리지 않습니다.

## 업데이트

대시보드 맨 아래에 지금 버전이 최신인지 나옵니다. 서버를 먼저 업데이트하고(여러 대라면 한 대씩), 복제본 목록에 **업데이트 필요**가 붙은 컴퓨터를 업데이트하세요. 설정과 터널은 그대로 남고, 업데이트하는 동안 연결이 잠깐 끊깁니다.

| 대상 | 방법 |
|---|---|
| 서버 | `sudo apt update && sudo apt install tunneler-server` |
| Linux 클라이언트 | `sudo tunneler-client update` |
| Windows 클라이언트 | 시작 메뉴의 **Tunneler**를 열고 **업데이트**를 누릅니다. 3.5.0 이하는 `TunnelerSetup.exe`를 다시 받아 설치합니다. |
| macOS 클라이언트 | **Tunneler**를 열고 **업데이트**를 누르거나 `sudo tunneler-client update`를 실행합니다. 4.1.0 이하는 `Tunneler.pkg`를 받아 설치합니다. |

## 서버 설정 바꾸기

설치할 때 입력한 도메인, 비밀번호, 포트 범위를 바꿉니다. 터널과 접근 정책은 그대로 남습니다.

```bash
sudo tunneler-server setup
```

### 고급 설정

`/etc/default/tunneler-server`에 추가하고 `sudo tunneler-server restart`로 적용합니다. 업데이트해도 유지됩니다.

| 이름 | 기본값 | 설명 |
|---|---|---|
| `PUBLIC_URL` | 접속한 주소 | 설치 명령과 로그인 화면에 쓸 서버 주소. 예: `https://tunnel.example.com` |
| `TRUSTED_PROXIES` | 자동 | 방문자 IP를 `X-Forwarded-For`에서 읽어도 되는 프록시. 정하지 않으면 이 서버의 nginx를 믿고, Cloudflare는 DNS에서 프록시를 켠 주소에서만 믿습니다. 다른 프록시를 앞에 둘 때는 `loopback,cloudflare,10.0.0.5`처럼 모두 적습니다. |
| `REQUEST_TIMEOUT` | `60` | 로컬 웹 서버가 아무 데이터도 보내지 않을 때 기다리는 시간(초) |
| `HISTORY_RETENTION_DAYS` | `90` | 접속 기록 보관 기간(일) |
| `GEO_SOURCE` | | `off`로 두면 국가 데이터를 내려받지 않습니다. 국가 표시와 국가별 제한을 쓸 수 없습니다. |
| `UPDATE_CHECK` | | `off`로 두면 새 버전이 있는지 확인하지 않습니다. 기본값은 한 시간마다, 그리고 대시보드를 열 때 GitHub에서 확인합니다. |

## 문제 해결

- **클라이언트가 대시보드에 안 보일 때**: 클라이언트 로그에서 `[ERR]`나 `[WARN]` 줄을 확인하세요. 대시보드의 **알림 > 거부된 연결**에도 이유가 나옵니다.
- **포트가 안 열릴 때**: 클라우드 보안 그룹이나 공유기에서 설치할 때 입력한 TCP·UDP 포트 범위를 허용했는지 확인하세요.
- **웹 주소가 403/404/502**: `403`은 IP, 국가, 봇, 시간 제한, `404`는 맞는 경로가 없음, `502`는 클라이언트가 서비스에 연결하지 못했음을 뜻합니다. 자세한 이유는 터널의 **실시간 로그**에 나옵니다.
- **Cockpit에 로그인하면 바로 연결이 끊길 때**: Cockpit이 모르는 주소의 웹소켓을 403으로 거부하는 것입니다. 경로의 서비스를 `https://localhost:9090`으로 바꾸고 **추가 설정**에서 인증서 검사를 끄세요. `http`로 두려면 Cockpit 컴퓨터의 `/etc/cockpit/cockpit.conf`에서 `[WebService]` 아래에 `ProtocolHeader = X-Forwarded-Proto`를 넣고 `sudo systemctl restart cockpit`을 실행하세요.
- **방금 등록한 주소만 안 열릴 때**: 쓰고 있는 네트워크의 DNS가 "그런 주소 없음"이라는 예전 답을 기억하고 있을 수 있습니다. 30분쯤 기다리거나, 휴대폰의 Wi-Fi를 끄고 열어 보세요.
- **대시보드 로그인이 차단됐을 때**: 서버에서 `sudo tunneler-server blocked`로 내 IP를 찾아 `sudo tunneler-server unblock IP`로 푸세요.
- **TURN 시험이 연결 안 됨으로 나올 때**: 화면에 나온 포트를 서버와 서버 업체의 방화벽, 공유기에서 여세요. 공인 IP가 서버에 직접 연결되어 있어도 서버 업체의 방화벽이 UDP를 막을 수 있습니다. TLS(5349)만 안 되면 `sudo tunneler-server turn enable`을 다시 실행하세요.
- **추가한 서버가 연결되지 않을 때**: 대시보드의 **서버**에 이유가 나옵니다. Cloudflare 토큰이 거절된다면 토큰의 클라이언트 IP 주소 필터링에 화면에 나온 IP를 추가하고, TCP 443에 연결할 수 없다면 서버 업체의 방화벽을 여세요.
- **HTTPS가 적용되지 않을 때**: **경로** 화면의 안내를 확인하세요. 자세한 기록은 `/etc/tunneler/domains.log`에 있습니다.

## 보안 권장사항

- 대시보드는 HTTPS로 사용하고, 2차 인증을 켜세요. 가능하면 **대시보드 허용 IP**도 설정하세요.
- 터널마다 토큰이 다릅니다. 유출이 의심되면 터널 개요에서 **토큰 교체**를 고르세요.
- 관리 화면처럼 공개하면 안 되는 웹 주소에는 로그인을 요구하세요.

## 제거

| 대상 | 방법 |
|---|---|
| 서버 | `sudo apt remove tunneler-server` (설정과 터널 유지)<br>`sudo apt purge tunneler-server` (모두 삭제) |
| Linux 클라이언트 | `sudo tunneler-client service uninstall`<br>APT로 설치했다면 이어서 `sudo apt purge tunneler-client` |
| Windows 클라이언트 | **설정 > 앱 > 설치된 앱**에서 Tunneler를 제거합니다. 토큰과 로그도 함께 지워집니다. |
| macOS 클라이언트 | Tunneler 창을 연 채 화면 위쪽 메뉴의 **Tunneler > Tunneler 제거…**를 누르거나 `sudo tunneler-client service uninstall`을 실행합니다. 토큰과 로그도 함께 지워집니다. |
| Docker 클라이언트 | `docker rm -f tunneler` |
