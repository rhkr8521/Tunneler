<div align="center">

<img src="server/web/favicon.svg" width="72" alt="">

# Tunneler

**직접 운영하는 터널 서버.** 공유기에서 포트를 열지 않고<br>집이나 회사 컴퓨터의 웹사이트, SSH, 게임 서버를 인터넷에 공개합니다.

[![릴리스](https://img.shields.io/github/v/release/rhkr8521/Tunneler?label=%EB%A6%B4%EB%A6%AC%EC%8A%A4&color=1f6b47)](https://github.com/rhkr8521/Tunneler/releases/latest)
[![테스트](https://img.shields.io/github/actions/workflow/status/rhkr8521/Tunneler/test.yml?branch=main&label=%ED%85%8C%EC%8A%A4%ED%8A%B8)](https://github.com/rhkr8521/Tunneler/actions/workflows/test.yml)
![서버](https://img.shields.io/badge/%EC%84%9C%EB%B2%84-Ubuntu%20%7C%20Debian-5a675f)
![클라이언트](https://img.shields.io/badge/%ED%81%B4%EB%9D%BC%EC%9D%B4%EC%96%B8%ED%8A%B8-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Docker-5a675f)

[**설치 페이지**](https://rhkr8521.github.io/Tunneler/) · [빠른 시작](#빠른-시작) · [사용 설명서](docs/guide.md) · [문제 해결](docs/guide.md#문제-해결) · [바뀐 점](CHANGELOG.md)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" width="860" alt="대시보드 첫 화면. 연결된 터널 수, 지금 접속 중인 사람과 국가, 송수신 속도 그래프가 보입니다.">
</picture>

</div>

## 어떻게 동작하나요

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-dark.svg">
  <img src="docs/images/how-light.svg" width="100%" alt="방문자는 공개 서버로 접속하고, 집이나 회사 안의 클라이언트가 서버로 먼저 연결해 둔 터널을 통해 서비스에 닿습니다.">
</picture>

공개 IP가 있는 컴퓨터 한 대에 **서버**를, 공개할 컴퓨터에 **클라이언트**를 설치합니다. 클라이언트가 서버로 먼저 연결하므로 공유기나 방화벽은 그대로 두면 됩니다. 주소와 포트는 모두 **웹 대시보드**에서 등록하고, 저장하면 바로 적용됩니다.

## 할 수 있는 것

| 기능 | 설명 |
|---|---|
| **웹 주소** | `photo.example.com`처럼 원하는 이름을 붙입니다. HTTPS 인증서는 자동으로 받고 갱신하며, WebSocket도 됩니다. |
| **TCP,&nbsp;UDP&nbsp;포트** | SSH, 데이터베이스, 게임 서버를 `tunnel.example.com:20000`처럼 공개합니다. |
| **비공개&nbsp;네트워크** | 인터넷에 공개하지 않고, 로그인한 컴퓨터만 내부망에 접속하게 합니다. |
| **Cloudflare&nbsp;도메인** | API 토큰을 한 번 연결하면 이름만 정해도 DNS와 인증서가 준비됩니다. |
| **로그인&nbsp;요구** | 관리 화면 같은 주소는 허락한 사용자만 들어오게 합니다. |
| **접속자와&nbsp;차단** | 지금 누가 어느 나라에서 접속 중인지 보고, 지난 기록은 달력과 통계로 봅니다. IP나 국가별로 막을 수 있습니다. 허용 시간과 대역폭 한도도 정할 수 있습니다. |
| **TURN&nbsp;서버** | 화상 통화 앱에 쓸 중계 서버와 임시 인증 API를 제공합니다. |
| **끊기지&nbsp;않는&nbsp;연결** | 컴퓨터가 켜지면 자동으로 연결되고, 같은 터널을 여러 대에서 실행하면 한 대가 꺼져도 이어집니다. |
| **서버&nbsp;여러&nbsp;대** | 터널 서버를 늘려 트래픽을 나눠 받습니다. 한 대가 꺼지면 방문자는 다른 서버로 들어갑니다. [설정 방법](docs/guide.md#서버-여러-대로-나눠-받기) |

<table>
  <tr>
    <td width="50%"><img src="docs/images/visitors.png" alt="접속자 탭. 접속 중인 IP와 국가, 접속한 주소가 표로 보입니다."></td>
    <td width="50%"><img src="docs/images/countries.png" alt="접근 정책의 국가별 접속 제한 화면. 차단할 국가를 고릅니다."></td>
  </tr>
  <tr>
    <td align="center">터널마다 접속자, 접속 기록, 차단 목록</td>
    <td align="center">국가별 접속 제한</td>
  </tr>
</table>

## 빠른 시작

준비물은 **공개 IP가 있는 Ubuntu 22.04+ 또는 Debian 12+ 서버**와 **도메인**입니다.

### 1. DNS와 포트 준비하기

`tunnel.example.com`의 **A 레코드**가 서버를 가리키게 합니다. Cloudflare라면 프록시를 끄고 **DNS 전용**(회색 구름)으로 둡니다. 그리고 클라우드 보안 그룹이나 공유기에서 아래 포트를 서버로 엽니다.

| 포트 | 쓰는 곳 |
|---|---|
| TCP `80`, `443` | 대시보드, 웹 주소, 클라이언트 연결 |
| TCP `20000-20100` | TCP 터널 (설치할 때 바꿀 수 있습니다) |
| UDP `21000-21100` | UDP 터널 (설치할 때 바꿀 수 있습니다) |

### 2. 서버 설치하기

```bash
sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server
```

서버 주소에 `tunnel.example.com`을 넣고 **HTTPS는 예**를 고릅니다. 끝나면 `https://tunnel.example.com/dashboard`를 엽니다.

### 3. 컴퓨터 연결하기

1. 대시보드에서 **터널 만들기**를 누르고 이름을 정합니다.
2. 운영체제를 고르고, 나온 명령을 공개할 컴퓨터에서 실행합니다. **Windows**는 `TunnelerSetup.exe`를 설치하고 토큰을 붙여 넣습니다.
3. 연결되면 **경로 추가**를 눌러 주소와 서비스를 등록합니다. 예: `photo.example.com` → `http://localhost:8888`

이후에는 클라이언트 컴퓨터를 건드릴 필요가 없습니다.

> [!TIP]
> 도메인이 Cloudflare에 있다면 **도메인** 메뉴에서 API 토큰을 먼저 연결하세요. 경로를 추가할 때 DNS와 인증서가 자동으로 준비됩니다. [자세히 보기](docs/guide.md#cloudflare-도메인-연결)

> [!IMPORTANT]
> 대시보드를 인터넷에 공개하므로 2차 인증을 켜 두세요. 서버에서 `sudo tunneler-server 2fa enable`을 실행하고 QR 코드를 Google Authenticator로 스캔합니다.

## 자주 쓰는 명령

<table>
<tr><th align="left">서버</th><th align="left">하는 일</th></tr>
<tr><td><code>sudo tunneler-server status</code></td><td>상태 보기</td></tr>
<tr><td><code>sudo tunneler-server logs</code></td><td>실시간 로그</td></tr>
<tr><td><code>sudo tunneler-server setup</code></td><td>도메인, 비밀번호, 포트 바꾸기</td></tr>
<tr><td><code>sudo tunneler-server 2fa enable</code></td><td>대시보드 2차 인증 켜기 (끄기: <code>2fa disable</code>)</td></tr>
<tr><td><code>sudo tunneler-server blocked</code></td><td>차단한 IP 보기 (풀기: <code>unblock IP</code>)</td></tr>
<tr><td><code>sudo tunneler-server turn enable</code></td><td>TURN 서버 켜기 (끄기: <code>turn disable</code>)</td></tr>
<tr><td><code>sudo tunneler-server servers</code></td><td>서버가 여러 대일 때 상태 보기</td></tr>
<tr><th align="left">클라이언트 (Linux, macOS)</th><th align="left">하는 일</th></tr>
<tr><td><code>tunneler-client status</code></td><td>상태 보기</td></tr>
<tr><td><code>sudo tunneler-client logs</code></td><td>실시간 로그</td></tr>
<tr><td><code>sudo tunneler-client update</code></td><td>업데이트</td></tr>
<tr><td><code>sudo tunneler-client service install &lt;토큰&gt;</code></td><td>다른 터널로 바꾸기</td></tr>
</table>

**서버 업데이트**는 아래 명령으로 합니다. 설정과 터널은 그대로 남습니다.

```bash
sudo apt update && sudo apt install tunneler-server
```

## 더 알아보기

- [사용 설명서](docs/guide.md): 도메인, 로그인 요구, 차단, 비공개 네트워크, TURN, 고급 설정, 제거 방법
- [개발 문서](docs/development.md): 폴더 구조, 테스트, 배포 방법
- [바뀐 점](CHANGELOG.md) · [사용한 오픈소스](THIRD_PARTY_LICENSES.md)

문제를 찾았다면 [이슈](https://github.com/rhkr8521/Tunneler/issues)에 남겨 주세요. 로그를 붙일 때는 토큰과 비밀번호를 지워 주세요.
