# hostveil-triage

[English](README.md)

리눅스 서버가 이미 침해되었는지 확인하는 [Hostveil](https://github.com/seolcu/hostveil) 애드온입니다. 실행 중인 서버에서 증거를 모아 디렉터리 하나에 저장하고, 그 증거로 알 수 있는 내용을 보고합니다. 이 디렉터리를 쓰는 것 외에는 서버를 바꾸지 않습니다.

## 설치

Hostveil 4.0 이상에서 설치합니다.

```bash
hostveil addon install triage
sudo hostveil triage
```

다른 컴퓨터에서 분석만 하려면 [릴리스 페이지](https://github.com/seolcu/hostveil-triage/releases)에서 해당 컴퓨터용 파일을 받아 `hostveil-triage`를 바로 실행합니다. 인자는 `hostveil triage`와 같습니다. 증거 수집은 리눅스에서만 되고, 나머지 명령은 macOS에서도 됩니다.

## 증거 수집

```bash
sudo hostveil triage --out /mnt/usb/evidence --since 30d
```

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `--out DIR` | `./hostveil-triage-<호스트>-<시각>` | 번들을 저장할 디렉터리입니다. 없거나 비어 있어야 합니다. 다른 사람에게 증거로 보여 줄 수 있다면 다른 디스크를 지정합니다. |
| `--since SPAN` | `30d` | 로그와 파일 변경을 읽을 기간입니다. `7d`, `2w`, `48h`처럼 씁니다. |
| `--sign-key FILE` | 없음 | 이 Ed25519 개인키로 `manifest.json`에 서명합니다. |
| `--tsa URL` | 없음 | 이 기관에서 `manifest.json`의 RFC 3161 타임스탬프를 받습니다. |
| `--json` | 꺼짐 | JSON으로 출력합니다. |

프로세스와 소켓을 먼저 읽고, 재부팅 뒤에도 프로그램을 다시 실행하는 파일과 로그를 차례로 읽습니다. 먼저 사라지는 증거부터 모으는 순서입니다. 비밀번호 해시는 복사하지 않습니다. `/etc/shadow`에서는 계정마다 비밀번호가 있는지, 없는지, 잠겨 있는지만 기록합니다.

## 판정

| 판정 | 의미 |
|---|---|
| Attempt | 성공한 흔적이 없는 공격입니다. 공개된 서버라면 늘 받는 스캔이나 비밀번호 추측이 여기에 들어갑니다. |
| Suspicious | 정상 서버에서도 생기는 일이라 직접 확인해야 합니다. |
| Compromise | 정상 서버에서는 생기지 않는 일입니다. 업로드 디렉터리에서 실행된 스크립트나 어떤 패키지에도 속하지 않는 setuid 프로그램이 예입니다. |

`report.md`의 항목마다 근거가 된 파일과 줄 번호가 있습니다. 서버에 기록이 남지 않아 답할 수 없는 질문도 함께 적습니다. 이런 질문은 대부분 Hostveil의 포렌식 준비도 점검(`hostveil scan --with forensic`)에서 나오며, Hostveil이 설치되어 있으면 triage가 이 점검을 실행합니다. 서버에 없는 명령과 읽지 못한 로그도 여기에 적습니다. xz, bzip2, zstd로 압축된 지난 로그는 번들에 복사하지만 압축을 풀어 읽지는 않습니다. 침해 흔적이 있으면 종료 코드는 3입니다.

## 번들 다루기

| 명령 | 하는 일 |
|---|---|
| `hostveil triage verify DIR` | 파일을 다시 해시해 바뀌거나, 없어지거나, 추가된 파일을 알려 줍니다. `--pub-key`로 서명을, `--tsa-ca`로 타임스탬프를 확인합니다. |
| `hostveil triage analyze DIR` | 번들만 읽고 보고서를 다시 만듭니다. 시간대가 없는 로그 시각은 수집한 서버의 시간대로 읽습니다. |
| `hostveil triage diff BASE CURRENT` | 두 번들을 비교해 새 계정, SSH 키, 자동 실행 파일, setuid 프로그램, 열린 포트, 커널 모듈, 컨테이너, 변경된 패키지를 보여 줍니다. 한쪽 번들에라도 없는 증거는 따로 적습니다. |
| `hostveil triage keygen` | Ed25519 키 쌍을 만듭니다. |
| `hostveil triage seal DIR` | 다른 컴퓨터로 복사한 번들에 서명하거나 타임스탬프를 받습니다. 조사 대상 서버에 개인키를 둘 필요가 없습니다. |
| `hostveil triage export DIR` | CASE/UCO JSON-LD 문서로 내보냅니다. |

`diff`의 종료 코드는 비교 결과를 나타냅니다. 모든 증거를 비교했고 침해 흔적이 없으면 0, 변경 가운데 침해 흔적이 있으면 3, 침해 흔적은 없지만 비교하지 못한 증거가 있으면 4입니다. `--json` 출력의 `gaps`에는 비교하지 못한 증거와 그 증거가 없는 번들, 이유가 들어갑니다. 기준 번들에 비교할 목록이 없으면 어떤 패키지에도 속하지 않는 setuid 프로그램처럼 그 자체로 침해 흔적인 항목만 변경으로 보고하고, 나머지는 `gaps`의 `uncompared`에 적습니다. root 권한 없이 수집한 번들은 읽지 못한 파일이 많아 대개 4가 나옵니다.

수집이 끝나면 `manifest.json`의 SHA-256이 출력됩니다. 이 값은 해당 서버에서 접근할 수 없는 곳에 적어 두세요. root 권한을 얻은 침입자는 증거와 매니페스트를 함께 고칠 수 있는데, 적어 둔 값과 비교하면 알아챌 수 있습니다.

## 한계

triage는 조사 대상 서버에서 실행되므로 그 서버의 커널과 도구를 사용합니다. 같은 정보를 여러 경로로 읽고 비교해 숨은 프로세스를 찾지만, 커널 루트킷은 모든 경로의 결과를 속일 수 있습니다. 침해 흔적이 없다는 보고서는 서버에 남은 기록에서 찾지 못했다는 뜻이며, 서버가 안전하다는 증명은 아닙니다.

## 측정 결과

rkhunter, chkrootkit, Lynis, UAC와 비교한 실험과 결과가 `lab/`에 있습니다. [lab/README.md](lab/README.md)를 참고하세요.

## 개발

Go 1.26 표준 라이브러리만 사용합니다. `scripts/gate.sh`가 CI와 같은 검사를 실행합니다. 보안 문제는 저장소의 Security 탭에서 비공개로 알려 주세요.

이 코드는 v3.41.1까지 Hostveil에 들어 있었고, 커밋 이력과 함께 분리했습니다. 예전 커밋의 `seolcu/hostveil#938` 같은 번호는 Hostveil 저장소의 PR을 가리킵니다.

## 라이선스

[GPL-3.0](LICENSE)
