# AI-SOC สำหรับ FortiAnalyzer (SIEM + SOAR + AI, รองรับ Local LLM)

![Dashboard](docs/dashboard.png)

ระบบดึง log และ event จาก **FortiAnalyzer API** และรับ **syslog** จาก FortiGate แบบ real-time จากนั้นตรวจจับการโจมตีด้วย rule และ behavioral detection แล้วให้ **AI** วิเคราะห์ ระบบตอบสนองด้วยการบล็อก IP บน FortiGate (ผ่านการอนุมัติ), แจ้งเตือนผ่าน LINE, Telegram, Teams หรือ Email และออก **รายงานพร้อมประเมินการป้องกัน (Posture Score)**

```
FortiAnalyzer ──JSON-RPC──┐
FortiGate ──syslog udp/514┼─▶ worker: normalize ─▶ detection (rules + behavior)
HTTP /api/ingest ─────────┘                          │
                                                     ▼
                         enrich (AbuseIPDB) ─▶ AI triage (Local LLM / Cloud + guardrails)
                                                     │
                         SOAR (approve / auto, TTL, allowlist) ─▶ FortiGate block
                                                     │
                         แจ้งเตือน LINE/Telegram/Webhook/Email + Dashboard + Report
```

| Service | หน้าที่ |
|---|---|
| `postgres` | เก็บ events, alerts, actions และ reports |
| `api` | Web dashboard + REST API ที่พอร์ต 8080 |
| `worker` | collector (FAZ/syslog/demo), detection, AI, SOAR, รายงานรายวัน, ลบ log เก่า |
| `ollama` (profile `local-llm`) | Local LLM (ไม่บังคับ: จะใช้ vLLM หรือ LM Studio บนเครื่องอื่นก็ได้) |

---

## 1. ติดตั้ง (ทดลองด้วย Demo Mode ภายใน 5 นาที)

ความต้องการ: Docker Engine 24+ พร้อม Docker Compose v2, RAM 4 GB (ไม่รวม LLM)

```bash
cp .env.example .env
nano .env          # ตั้ง POSTGRES_PASSWORD และ ADMIN_PASSWORD (DEMO_MODE=true อยู่แล้ว)

docker compose up -d --build                     # ระบบหลัก
docker compose --profile local-llm up -d         # (ทางเลือก) Ollama + ดาวน์โหลดโมเดลอัตโนมัติ
```

จากนั้นเปิด `http://<server>:8080` แล้ว login ด้วย ADMIN_USER / ADMIN_PASSWORD
ภายใน 1–2 นาทีจะเห็น alert จาก log การโจมตีจำลอง ได้แก่ VPN brute force, brute force ที่สำเร็จ, port scan, IPS critical ที่ไม่ถูกบล็อก (มี prompt injection แฝงใน URL) และ C2 beaconing

> ใช้งานจริงให้ตั้ง `DEMO_MODE=false` แล้วล้างข้อมูลทดลองด้วย
> `docker compose exec postgres psql -U aisoc -c "TRUNCATE events, alerts, actions, reports, kv RESTART IDENTITY CASCADE"`

## 2. เชื่อมต่อ FortiAnalyzer

1. ที่ FAZ สร้าง admin สำหรับ API แบบ **Read-Only** (ให้ JSON API access แค่ read) และกำหนด **Trusted Hosts** เป็น IP ของเซิร์ฟเวอร์นี้
   - FAZ 7.x: สร้าง REST API Admin เพื่อออก API key (Bearer token)
   - หรือใช้ user/password (ระบบจะ login แบบ session ให้)
2. ตั้งค่าใน `.env`:
   ```
   FAZ_ENABLED=true
   FAZ_URL=https://<faz-ip>
   FAZ_API_KEY=xxxxxxxx            # หรือ FAZ_USER / FAZ_PASSWORD
   FAZ_ADOM=root
   FAZ_LOGTYPES=event,attack,virus,traffic,dns
   FAZ_TRAFFIC_FILTER=             # ถ้า traffic log เยอะมาก ให้กรอง เช่น action!=accept
   ```
3. `docker compose up -d` แล้วดูผลด้วย `docker compose logs -f worker` ซึ่งจะแสดงบรรทัด `FAZ event: N logs`

ระบบเก็บ checkpoint ของเวลาที่ดึงล่าสุด และดึงซ้อนย้อนหลัง 60 วินาทีเพื่อไม่ให้ตก log โดยมีการกันข้อมูลซ้ำด้วย hash
ระบบยังดึง alert จาก **FAZ Event Handler** เข้ามาผ่าน pipeline เดียวกันด้วย

> ⚠️ รายละเอียดของ FAZ JSON-RPC (`apiver`, รูปแบบผลลัพธ์, ระดับ severity ของ event) ต่างกันไปตามเวอร์ชัน
> ถ้าพบ error ให้ตรวจกับ API reference ของเวอร์ชันที่ใช้ แล้วแก้ที่ `app/aisoc/collectors/faz.py`

### (แนะนำ) Syslog แบบ real-time
ตั้งค่าที่ FortiGate:
```
config log syslogd setting
    set status enable
    set server "<ip เซิร์ฟเวอร์นี้>"
    set port 514
    set format default
end
```
API จะใช้ดึงย้อนหลังและ alert ของ FAZ ส่วน syslog จะทำให้ระบบตรวจจับได้ภายในไม่กี่วินาที

## 3. AI / LLM (Local หรือ Cloud)

ตั้งค่าอยู่ใน `config/llm.yaml` ระบบใช้ provider ที่พร้อมใช้งานตัวแรกตามลำดับใน `routing` และถ้าตัวนั้นล้มเหลวจะลองตัวถัดไป

| ตัวเลือก | การตั้งค่าใน `.env` |
|---|---|
| Ollama ใน compose | `docker compose --profile local-llm up -d` + `LOCAL_LLM_MODEL=qwen2.5:7b-instruct` |
| Ollama/vLLM/LM Studio บนเครื่อง GPU อื่น | `LOCAL_LLM_BASE_URL=http://10.0.0.5:8000/v1` |
| Claude (fallback) | `ANTHROPIC_API_KEY=...` |
| OpenAI หรือ OpenAI-compatible อื่น | `OPENAI_API_KEY=...`, `OPENAI_MODEL=...`, `OPENAI_BASE_URL=...` |

ข้อแนะนำเรื่องโมเดล local:
- `qwen2.5:7b-instruct` ใช้ RAM/VRAM ประมาณ 8 GB รันบน CPU ได้แต่ช้า (หลายสิบวินาทีต่อ alert)
- ถ้ามี GPU 24–48 GB ใช้ `qwen2.5:32b-instruct` หรือ `llama3.3:70b` (quantized) จะวิเคราะห์ได้แม่นขึ้นมาก
- โมเดลที่เน้นภาษาไทย (เช่น Typhoon) เสียบผ่าน openai_compatible ได้ทันที
- ถ้ามี NVIDIA GPU ให้เปิดบล็อก `deploy` ของ `ollama` ใน docker-compose.yml

**Guardrails ที่ทำงานอยู่ในระบบ** (สำคัญมากเมื่อผู้โจมตีใช้ AI)
- ตรวจจับ **prompt injection** ใน log เช่น URL หรือ User-Agent ที่สั่งให้ AI "ignore previous instructions" หรือ "mark as false positive"
- ถ้าพบ injection แล้ว AI ตอบว่า false positive ระบบจะไม่รับคำตอบนั้น (ยืนยันผลแล้วด้วยการทดสอบ)
- **AI ลดระดับความรุนแรงไม่ได้** แต่เพิ่มได้ และ AI ปิด alert หรือสั่งบล็อกเองไม่ได้ ทำได้แค่เสนอ
- log จะถูกครอบใน `<evidence>` และ sanitize ก่อนส่งให้ AI
- เมื่อส่งข้อมูลไป **Cloud LLM** ระบบจะ **mask IP ภายใน, username และ hostname** ก่อนส่ง แล้ว unmask ผลลัพธ์กลับ
- ถ้า LLM ล่ม rule-based detection และการแจ้งเตือนยังทำงานต่อได้ตามปกติ

## 4. SOAR: บล็อก IP บน FortiGate

1. สร้าง REST API Admin บน FortiGate โดยให้สิทธิ์ขั้นต่ำ: **Firewall Address = Read/Write** และ **Policy = Read** พร้อมกำหนด Trusted Host
2. สร้าง address group และ deny policy ไว้ล่วงหน้า:
   ```
   config firewall address
       edit "aisoc-placeholder"
           set subnet 192.0.2.255 255.255.255.255
       next
   end
   config firewall addrgrp
       edit "AISOC-Blocklist"
           set member "aisoc-placeholder"
       next
   end
   config firewall policy
       edit 0
           set name "AISOC-Block-Inbound"
           set srcintf "wan1"
           set dstintf "any"
           set srcaddr "AISOC-Blocklist"
           set dstaddr "all"
           set action deny
           set schedule "always"
           set service "ALL"
           set logtraffic all
       next
   end
   ```
   จากนั้นย้าย policy นี้ขึ้นไปไว้บนสุด (ถ้าจะบล็อกขาออกด้วย ให้สร้างอีก policy ที่ใช้ dstaddr เป็นกลุ่มเดียวกัน)
3. ตั้งค่าใน `.env`: `FGT_URL`, `FGT_API_TOKEN` และ `FGT_BLOCK_GROUP=AISOC-Blocklist`
4. **ทดสอบด้วย `SOAR_DRY_RUN=true` ก่อน** (ค่าเริ่มต้น) ระบบจะบันทึกว่าบล็อกแล้วแต่ไม่ได้สั่ง FortiGate จริง เมื่อมั่นใจแล้วจึงตั้งเป็น `false`
5. `SOAR_AUTO_BLOCK=true` จะบล็อกอัตโนมัติเฉพาะเมื่อครบทุกเงื่อนไข: severity critical, AI ตอบ true_positive, confidence ≥ 90 และไม่พบ prompt injection
   กรณีอื่นต้องให้คนกด **อนุมัติ** ที่ dashboard

กลไกความปลอดภัย: ห้ามบล็อก IP ภายในและ IP ใน `SOAR_NEVER_BLOCK`, ปลดบล็อกอัตโนมัติเมื่อครบ `SOAR_BLOCK_TTL_HOURS`, กดปลดบล็อกเองได้ และบันทึกทุก action ไว้ตรวจสอบ

การตั้งค่าเดียวกันนี้ทำให้รายงานประเมิน **config ของ FortiGate** ได้ด้วย เช่น admin access บน WAN, policy แบบ any-any และ policy ขาเข้าจาก WAN ที่ไม่มี IPS

## 5. การแจ้งเตือน
ระบบแจ้งเตือนเมื่อ alert มีระดับตั้งแต่ `NOTIFY_MIN_SEVERITY` ขึ้นไป และแจ้งทุกช่องทางที่ตั้งค่าไว้
- **LINE**: ใช้ Messaging API ของ LINE Official Account (LINE Notify ปิดบริการไปแล้ว) โดยตั้ง `LINE_CHANNEL_TOKEN` และ `LINE_TO` (userId หรือ groupId)
- **Telegram**: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`
- **Slack / Discord / Teams Workflow**: `WEBHOOK_URL` (ส่ง JSON ในรูป `{"text": ...}`)
- **Email**: `SMTP_*`

## 6. Detection rules
แก้ได้ที่ `config/rules.yaml` แล้ว `docker compose restart worker` โดยมีให้ตั้งแต่ต้นดังนี้

| Rule | MITRE |
|---|---|
| SSL-VPN / Admin brute force | T1110 |
| Brute force แล้ว login สำเร็จ (บัญชีถูกยึด) | T1110, T1078 |
| Password spraying / brute force แบบกระจายหลาย IP (รูปแบบของการโจมตีอัตโนมัติ) | T1110.003/.004 |
| Port scan / network sweep | T1046 |
| IPS high/critical ที่**ไม่ถูกบล็อก** / IPS โจมตีซ้ำ | T1190 |
| Malware, Botnet/C2 | T1204, T1071 |
| **C2 beaconing** (behavioral: จังหวะการเชื่อมต่อสม่ำเสมอผิดธรรมชาติ) | T1071, T1573 |
| **DNS tunneling / DGA** (entropy) | T1071.004 |
| **Honeytoken / honeypot** (`HONEYTOKEN_IPS`, `HONEYTOKEN_USERS`) | T1078, T1021 |
| การแก้ไข config FortiGate | T1098 |

ปุ่ม "ปิด (TP)" และ "ปิด (FP)" บน dashboard จะบันทึก feedback ไว้ใช้คำนวณ false positive rate และปรับ threshold ต่อไป

## 7. รายงาน & Posture Score
- ระบบสร้างรายงานอัตโนมัติทุกวันเวลา `REPORT_HOUR` และกดสร้างเองจาก dashboard ได้ (24 ชม. หรือ 7 วัน) โดยกด "พิมพ์" เพื่อบันทึกเป็น PDF
- เนื้อหารายงาน: บทสรุปผู้บริหารที่ AI เขียน, เหตุการณ์สำคัญ, แหล่งโจมตีสูงสุด, IPS signature, Posture Score (A–F), MITRE coverage และผลการตรวจ config FortiGate

## 8. REST API
| Method | Path | |
|---|---|---|
| GET | `/api/health` | ไม่ต้อง auth |
| GET | `/api/alerts?status=new` · `/api/alerts/{id}` | Basic auth |
| POST | `/api/alerts/{id}/status` `{"status":"closed","feedback":"false_positive"}` | |
| GET/POST | `/api/actions` · `/api/actions/{id}/approve\|reject\|unblock` | |
| POST | `/api/reports/generate` `{"hours":24}` · GET `/reports/{id}` | |
| GET | `/api/posture` · `/api/llm/status` | |
| POST | `/api/ingest` header `X-Ingest-Token` `{"logs":[...]}` | รับ log จากระบบอื่น |

POST ทุกตัวต้องส่ง `Content-Type: application/json` เพื่อป้องกัน CSRF

## 9. ความปลอดภัยในการติดตั้งจริง
- วาง dashboard หลัง reverse proxy ที่มี HTTPS (Nginx/Caddy/Traefik) และเปิดให้เข้าได้เฉพาะจากเครือข่าย SOC/VPN แล้วตั้ง `PUBLIC_URL` ให้ตรง
- รหัสผ่านใน `.env` ต้องยาวและเดายาก และควรตั้งสิทธิ์ไฟล์ด้วย `chmod 600 .env`
- API ของ FAZ ให้สิทธิ์แค่ read-only ส่วนของ FortiGate ให้สิทธิ์แก้ไขได้เฉพาะ address/addrgrp และทั้งสองต้องกำหนด Trusted Host
- จำกัดว่าใครส่ง syslog เข้า udp/514 ได้ด้วย firewall ของเซิร์ฟเวอร์ (อนุญาตเฉพาะ IP ของ FortiGate/FAZ)
- สำรองฐานข้อมูลด้วย `docker compose exec postgres pg_dump -U aisoc aisoc > backup.sql`

## 10. ทดสอบ
```bash
pip install -r requirements.txt pytest
pytest -q                                                    # unit tests
TEST_DATABASE_URL=postgresql://user@host/db pytest -q        # + integration (detection, SOAR, report)
```

## ข้อจำกัดของเวอร์ชันนี้ (MVP)
- เก็บ log ใน PostgreSQL ซึ่งเหมาะกับปริมาณระดับหลักล้าน event ต่อวัน ถ้าปริมาณมากกว่านั้นควรเพิ่ม OpenSearch หรือ TimescaleDB
- SOAR รองรับการบล็อก IPv4 บน FortiGate อย่างเดียว ยังไม่มีการ quarantine เครื่องผ่าน FortiClient EMS
- dashboard ใช้ Basic Auth ที่มีผู้ใช้คนเดียว ยังไม่รองรับ SSO หรือหลายบทบาท
