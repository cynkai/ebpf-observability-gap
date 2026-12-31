# ebpf-observability-gap

[![test](https://github.com/cynkai/ebpf-observability-gap/actions/workflows/test.yml/badge.svg)](https://github.com/cynkai/ebpf-observability-gap/actions/workflows/test.yml)
![dependencies: stdlib only](https://img.shields.io/badge/dependencies-stdlib_only-brightgreen)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**보안 로그가 비어 있을 때, 정말 아무 일도 없었던 걸까요, 아니면 수집기가 못 본 걸까요?**

> **English summary.** When an eBPF security collector (Falco, Tetragon) logs nothing for five minutes, was the host quiet, or was the collector blind — crashed, dropping events from its ring buffer, or losing them to log rotation? `gapfind` labels every time window as observed, quiet, delayed, lost (proven) or suspected, using evidence the collectors can give about themselves: drop counters, heartbeats (process start time + kernel event counter), stored-vs-emitted counts, and cross-checks between two collectors on the same host. On 35 hand-labelled gaps the rules made no wrong call (30 right, 5 deferred), and 96 randomly injected faults were all classified correctly. Asking an LLM to judge the evidence-free gaps was not reliable — more evidence helped, smarter guessing didn't. Python stdlib only; `pip install .` gives `gapfind` and `tetragon-heartbeat`. Experiments ran on one Mac (Docker, kind, lima VMs); see [Limits](#한계).

Falco / Tetragon 로그에서 "조용했던 구간"과 "관측되지 않은 구간"을 구분하는 분석기와, 그걸 확인한 실험 기록입니다. [왜 로그의 공백이 문제인가](docs/background.md)

## 결론 먼저

1. **로그만 봐서는 구분할 수 없습니다.** 하지만 수집기가 자기 상태를 같이 남기면(하트비트, 카운터) 대부분 기계적으로 구분됩니다.
2. **증거로 판정하는 규칙만으로 틀린 답이 없었습니다.** 손으로 정답을 매긴 35개 구간에서 30개를 맞히고 5개는 판단을 보류했고, 무작위로 넣은 장애 96개 구간은 모두 맞혔습니다.
3. **증거가 없는 구간을 LLM에게 맡겨 봤지만 믿을 만하지 않았습니다.** 실행마다 답이 바뀌었고, 여러 번 물어 투표해도 일관되게 틀리는 건 고쳐지지 않았습니다. 판단을 바꾼 건 더 똑똑한 추론이 아니라 **더 많은 증거**였습니다.

## 한눈에 보기

Falco 두 대(node-a, node-b)를 띄우고 node-a만 두 번 멈춘 실험입니다. 10초마다 한 칸입니다.

```
█ 관측  · 조용  ~ 지연  X 유실(확정)  ? 유실(추정)

[node-a/falco]  █████~~~█████XXX·████
  [DELAYED] 09:17:20–09:17:50  하트비트 44초 끊김, 커널 카운터 연속 (+897건), 드롭 0
  [LOST   ] 09:18:40–09:19:10  수집기 재시작 (프로세스 시작 시각 변경) · 신호 공백 41.2초

[node-b/falco]  █████████████████████
```

두 공백은 로그만 보면 똑같이 "40초간 아무것도 없음"입니다. 하지만

- 첫 번째(`docker pause`)는 커널이 이벤트를 계속 쌓아 두었다가 재개 후 처리했습니다 → **관측됨, 늦게 처리됨**
- 두 번째(컨테이너 삭제)는 수집기가 없어서 아무도 기록하지 않았습니다 → **관측 안 됨**

이 차이는 수집기가 5초마다 남긴 하트비트의 두 숫자(프로세스 시작 시각, 커널 이벤트 카운터)로 가려집니다.

## 어떻게 구분하나: 증거 다섯 가지

| 증거 | 무엇을 비교하나 | 잡아내는 것 | 실험에서 본 예 |
|---|---|---|---|
| **드롭 카운터** | 수집기가 스스로 센 "버린 이벤트 수" | 버퍼가 넘친 구간 | Falco를 CPU 5%로 묶자 5초에 수십만 건 드롭 |
| **하트비트** | 끊긴 앞뒤의 프로세스 시작 시각, 커널 이벤트 카운터 | 재시작(`LOST`) vs 일시 정지(`DELAYED`) | 위 "한눈에 보기" |
| **저장 단계 대조** | "내보냈다"고 센 이벤트 수 vs 로그에 실제로 남은 줄 수 | 로그 회전·용량 제한으로 지워진 구간 | 6만 3천 건을 내보냈는데 로그에는 1,862건 |
| **교차 확인** | 같은 호스트의 다른 수집기가 그 시각 본 것 | 한쪽 수집기만 죽은 구간 | Tetragon이 꺼진 동안 Falco는 워크로드를 계속 봄 |
| **워크로드 리듬** (증거가 없을 때) | 주기적으로 도는 프로세스가 끊겼는지 | 추정만 가능 → `SUSP` | 워크로드가 멈춘 건지 수집기가 멈춘 건지 모름 |

위의 네 가지는 모두 **"수집기에게 스스로를 증언하게 하는"** 방법입니다. 운영에서 쓰는 하트비트·dead man's switch(Alertmanager의 `Watchdog` 알림 같은) 패턴을 보안 로그에 적용한 셈입니다.

판정 결과는 다섯 상태 중 하나입니다.

| 상태 | 뜻 |
|---|---|
| `OBS` █ | 관측됨 |
| `QUIET` · | 관측됨, 조용했음 (수집기는 살아 있었음) |
| `DELAYED` ~ | 관측됨, 늦게 처리됨 |
| `LOST` X | 관측 안 됨 (증거로 확정) |
| `SUSP` ? | 관측 안 됨으로 추정 (증거 없음) → 판단 보류, 또는 `--llm` |

자세한 판정 순서는 [docs/reference.md](docs/reference.md#동작-방식)에 있습니다.

## 정확도

한 대의 Mac(Apple M4)에서 Docker, kind, lima VM으로 실험 여덟 가지를 돌려 확인했습니다.

| 채점 대상 | 구간 | 규칙만 |
|---|---|---|
| 손으로 정답을 매긴 구간 ([cases.json](cases.json)) | 35 | **30 맞힘, 0 틀림**, 5 보류 |
| 자동 장애 주입, 하트비트 + 교차 확인 | 48 | **48 맞힘** |
| 자동 장애 주입, 교차 확인만 | 48 | **48 맞힘** |
| 자동 장애 주입, Tetragon 혼자 (증거 없음) | 21 | 18 맞힘, 0 틀림, 3 보류 |

보류는 전부 하트비트도 다른 수집기도 없는 로그에서 나왔습니다. 증거가 없으면 모른다고 답하도록 만든 결과입니다.

[실험별 요약, LLM 실험, 실수에서 배운 것](docs/results.md)

## 빠른 시작

```bash
pip install .                                   # gapfind, tetragon-heartbeat 명령 (외부 의존성 없음)
gapfind sample.jsonl                            # 합성 샘플로 바로 확인
gapfind falco.jsonl tetragon.jsonl heartbeat.jsonl --window 5 --html report.html
gapfind falco.jsonl --follow --webhook <Slack 웹훅 URL> --metrics-port 9109   # 실시간 알림 + Prometheus
```

수집기 쪽 설정은 두 가지면 됩니다.

```bash
# Falco: 5초마다 metrics 스냅숏을 로그에 남긴다 (하트비트 + 드롭 카운터 + 내보낸 알림 수)
falco -o json_output=true -o metrics.enabled=true -o metrics.interval=5s -o metrics.output_rule=true

# Tetragon: 메트릭 서버를 켜고, 같은 호스트에서 하트비트 스크립트를 돌린다
tetragon --export-filename tetragon.jsonl --metrics-server :2112
tetragon-heartbeat --node <node_name> --out heartbeat.jsonl
```

모든 옵션, LLM 판단, 알림 형식, 테스트는 [docs/reference.md](docs/reference.md)에 있습니다.

## 한계

- 모든 실험은 한 대의 Mac 위 컨테이너·VM에서 했습니다. 실제 서버나 클라우드 클러스터에서 오래 돌려 보지는 않았습니다.
- 기준값(창 크기, 주기 판정, 조용함 기준)은 이 실험들에서 정했습니다. 자동 장애 주입으로 새 장애에도 맞는지 확인했지만, 같은 환경 안에서의 확인입니다.
- 교차 확인은 두 수집기가 같은 종류의 활동을 본다고 가정합니다.
- 하트비트도 교차 확인도 없는 로그에서는 여전히 "모르겠다"가 최선의 답입니다.

## 문서

[실험 결과와 배운 것](docs/results.md) · [실험별 상세 기록](docs/experiments.md) · [설치와 모든 옵션](docs/reference.md) · [CHANGELOG](CHANGELOG.md) · [Releases](https://github.com/cynkai/ebpf-observability-gap/releases)

## License

[MIT](LICENSE)
