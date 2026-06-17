# SYW2+ Client Patcher

임진록2+ 조선의 반격(SYW2+) 클라이언트를 커뮤니티 서버에 연결할 수 있도록 패치하는 도구입니다.
브라우저 · Python · 네이티브(C) 세 가지 형태로 동일한 패치를 제공합니다.

## 패치 항목

| 모드 | 내용 |
|------|------|
| `chat` | 하드코딩된 채팅 IP 덮어쓰기 루틴을 NOP 처리하여 DNS(`chat.hqteam.net`)가 정상 동작하게 하고, 필요 시 서버 주소를 임의의 IP/호스트명으로 교체 |
| `lobby` | 로비 헤더의 "이용자 수"가 항상 0으로 표시되는 버그 수정 |

기본 모드(`all`)는 `chat` + `lobby`를 함께 적용합니다.
오프셋과 동작 원리는 [`docs/PATCHES.md`](docs/PATCHES.md)를 참고하세요.

## 사용법

### 웹 (설치 불필요)

[`web/index.html`](web/index.html)을 브라우저에서 엽니다.

1. 클라이언트 실행 파일을 드래그 앤 드롭 또는 클릭하여 선택
2. 서버 주소 입력 (빈칸이면 원본 도메인 `chat.hqteam.net` 유지)
3. **패치 및 다운로드** → `*_patched.exe` 자동 저장

파일은 서버로 전송되지 않고 브라우저 내 JavaScript로 처리됩니다.

### Python (3.8+)

```bash
cd python
python patch_client.py --server-ip 192.168.0.10 client.exe    # chat + lobby
python patch_client.py --server-host myserver.example.com client.exe
python patch_client.py --preserve-chat-domain client.exe      # 원본 도메인 유지
python patch_client.py --unpatch client.exe                   # 원본 복원
python patch_client.py client.exe                             # 인터랙티브 프롬프트
```

`patch_chat_ip.py` / `patch_lobby_count.py`는 각각 `--mode chat` / `--mode lobby` 래퍼입니다.

### 네이티브 (C, 의존성 없음)

```bash
cd native
make                                  # 또는: gcc -O2 -o client_patcher patch_client.c
./client_patcher --server-ip 192.168.0.10 client.exe
```

옵션은 Python 버전과 동일합니다.

## 옵션

| 옵션 | 설명 |
|------|------|
| `--server-ip <ip>` | 채팅 서버 IPv4 주소 |
| `--server-host <host>` | 채팅 서버 호스트명 (최대 15자) |
| `--preserve-chat-domain` | `chat.hqteam.net` 유지, IP 덮어쓰기 루틴만 NOP |
| `--mode all\|chat\|lobby` | 패치 대상 선택 (기본: `all`) |
| `--unpatch` | 원본 바이트 복원 |
| `<exe_path>` | 대상 클라이언트 실행 파일 경로 (**필수**) |

`--server-ip`, `--server-host`, `--preserve-chat-domain`은 상호 배타적입니다.

## hosts 설정 (선택)

서버를 IP로 직접 지정하는 대신, 원본 도메인을 유지하고 hosts 파일로 우회할 수도 있습니다.
[`scripts/setup_hosts.bat`](scripts/setup_hosts.bat)을 **관리자 권한**으로 실행하면
`hqteam.hqteam.net` / `chat.hqteam.net`을 지정한 IP로 매핑합니다.

```bat
scripts\setup_hosts.bat 192.168.0.10
```

## License

MIT License — [LICENSE](LICENSE) 참조.
