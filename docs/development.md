# 개발 문서

## 구조

```text
방문자 ── HTTPS / TCP / UDP ──> 서버 (공개 IP) <══ 서버마다 WebSocket 연결 4개 ══ 클라이언트 (사설망) ──> 서비스
```

서버는 들어온 요청에 맞는 경로를 찾아 클라이언트로 보내고, 클라이언트는 그 경로에 등록된 서비스에 연결합니다.

```
.
├─ server/                서버 프로그램과 대시보드(web/)
│  ├─ server.py  routes.py(경로)  access.py(로그인)  turn.py turnshare.py(TURN)
│  ├─ cloudflare.py(DNS 연동)  cluster.py(서버 여러 대)  geo.py(국가)  history.py(접속 기록)
│  └─ twofactor.py(2차 인증)  update.py(새 버전 확인)  admin_cli.py(2fa, blocked, servers 같은 관리 명령)
├─ client/                클라이언트 프로그램(client.py)
│  ├─ install.sh install.ps1 run.py   대시보드가 안내하는 설치 명령이 내려받는 파일
│  ├─ tunneler-client service.sh      설치한 뒤 쓰는 관리 명령
│  ├─ desktop.py selfupdate.py        Windows와 macOS 프로그램이 함께 쓰는 코드
│  ├─ windows/                        Windows 프로그램과 설치 파일
│  └─ mac/                            macOS 프로그램(Tunneler.swift)과 설치 파일
├─ packaging/             .deb 패키지 (build_deb.sh로 만듭니다)
├─ site/                  설치 안내 페이지 (rhkr8521.github.io/Tunneler)
├─ tests/                 자동 테스트
└─ docs/                  설명서와 그림
```

**전송 방식**: 클라이언트와 서버는 WebSocket(TLS)으로 통신합니다. QUIC도 같은 조건에서 비교했지만, Python 구현의 처리량이 손실 없는 회선에서 WebSocket의 1/4 이하여서 쓰지 않습니다. 대신 큰 전송 때문에 작은 요청이 늦어지지 않도록 보내는 순서를 조절합니다.

## 테스트

```bash
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/python -m pytest -n 8 tests
packaging/build_deb.sh server 0.0.1   # dist/에 .deb를 만듭니다
```

## 배포

1. [CHANGELOG.md](../CHANGELOG.md)에 `## 4.2.0`처럼 새 버전의 내용을 적고 `main`에 합칩니다.
2. 태그를 올립니다: `git tag v4.2.0 && git push origin v4.2.0`

나머지는 자동입니다. 테스트를 통과하면 APT 저장소와 [설치 페이지](https://rhkr8521.github.io/Tunneler/), GitHub Release를 차례로 배포하고, 마지막에 공개된 주소에서 실제로 설치해 확인합니다. 도중에 실패하면 Actions에서 실패한 작업만 다시 실행하면 됩니다. 이미 배포한 버전보다 낮거나 같은 태그는 시작할 때 거부합니다.

설치 페이지만 고쳤다면 `main`에 합친 뒤 `gh workflow run pages.yml`로 바로 반영합니다. 새 버전은 나오지 않습니다.

Windows 설치 파일은 [windows.yml](../.github/workflows/windows.yml)이, macOS 설치 파일은 [mac.yml](../.github/workflows/mac.yml)이 만들고 실제로 설치해 시험합니다. 인터넷이 막힌 서버라면 `TunnelerSetup.exe`와 `Tunneler.pkg`를 `/var/lib/tunneler/`에 넣어 두면 대시보드가 그 파일을 내려줍니다.
