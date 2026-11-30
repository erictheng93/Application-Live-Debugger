# Phase 2 工作項目與驗收條件

本文件把 [PRD](../PRD.md) §5、§7.1、§8、§9 的 Phase 2 要求拆成可實作、可稽核的工作項目。需求以 PRD 為準；里程碑劃分、順序與「待決事項」是提議，尚未定案。驗收只接受可重複執行的測試或可稽核紀錄（PRD §9）。

## 前提

| 項目 | 狀態 | 對 Phase 2 的影響 |
| --- | --- | --- |
| Phase 1 發布門檻 | 未通過，NFR-03 待專屬 vCPU 的 Linux 6.6 量測 | Phase 2 可平行開發，但 Phase 1 不得標記完成；Phase 2 Gate 要求 Phase 1 全部回歸 |
| 稽核檔可被單一 actor 填滿 | 修正中 | 2D 的稽核查詢與 RBAC 建立在其上 |
| CPU 保護與停止時的事件保留 | 修正中 | 2B 的內建探針會長時間掛載，依賴此保護 |
| Phase 1 延期項目 | 未處理 | 合併函式偵測、覆蓋率導引 fuzz、C 編譯 fixture、沙盒外 ELF 標頭解析；須在 release notes 標明或於 2F 前處理 |

## 待決事項（開工前需決定）

| # | 問題 | 建議 | 影響的里程碑 |
| --- | --- | --- | --- |
| D1 | Request 關聯機制 | 採用版本化應用 marker ABI 提供明確 context ID、應用量測值及 Future 階段，使用 Aya 擷取並核對獨立回執；不以 TID 推斷（FR-204 禁止） | 2C |
| D2 | API 服務的行程邊界 | 獨立的無特權服務，經現有 Unix socket 與 agent 通訊；agent 維持唯一高權限元件（SEC-01） | 2D、2E |
| D3 | Snapshot 與稽核的儲存 | 單機嵌入式資料庫；保留期用 PRD §7.1 的提案值（snapshot 24 小時、稽核 90 天），可由政策縮短 | 2D |
| D4 | 身份驗證 | OIDC；CI 用本機測試用 IdP，不依賴外部服務 | 2D |
| D5 | Dashboard 技術選型 | 由你決定；限制是 UI 只能呼叫 2D 的 API，不得有自己的後門 | 2E |
| D6 | CI 中的 PostgreSQL | 放進現有 QEMU 客體映像，與 fixture 同機執行 | 2B、2C |

## 里程碑與相依

```
2A 擷取計畫擴充 ──────────────┐
2B Fixture 與內建探針 → 2C 非同步關聯 ─┼→ 2F 發布門檻
2D API 與管理 → 2E Dashboard ──────┘
```

2A、2B、2D 互不相依，可同時開始。安全限制自每個里程碑的第一個 commit 起生效，不得留到 2F（比照 PRD §4.3）。

## 2A 擷取計畫擴充

| 項目 | 需求 | 工作內容 | 驗收條件 |
| --- | --- | --- | --- |
| 2A-1 | FR-201 | Resolver 解析 struct 成員位移與指標解參照，產生多步驟擷取計畫；wire 版本遞增；政策白名單擴充為 member path（SEC-02） | 已知 fixture 上 `order.customer.id` 等核准路徑的值與原始碼真值一致；計畫的讀取範圍經測試證明不含相鄰未核准欄位 |
| 2A-2 | FR-201、§7.1 | eBPF 端執行有限步驟的讀取 | 深度上限 3、每計畫最多 16 個 operation；循環、NULL、位址溢位、超深路徑各有負向測試，回覆明確狀態且不讀取 |
| 2A-3 | FR-202 | 巢狀 struct、`&str`、`String`、有限 `Vec`、已核准的 reference／`Box` | 每種型別在 O0–O3 有真值比對；layout 依該次 build 的 DWARF 驗證，不符即拒絕；長度上限 256 bytes、集合最多 16 元素；無效 UTF-8 與截斷有明確狀態 |
| 2A-4 | SEC-03、FR-111 | 新型別全部經過既有脫敏路徑 | canary 字串不出現在 CLI、MCP、稽核、日誌與錯誤回應；字串預設遮罩，僅核准的公開字面值可輸出 |
| 2A-5 | NFR-01 | 擴充真值表 | 新增至少 100 筆 Phase 2 型別案例，宣告成功的值 100% 正確；`Option`／`Result`、浮點數未驗證前回覆 unsupported |

## 2B Fixture 與內建探針

| 項目 | 需求 | 工作內容 | 驗收條件 |
| --- | --- | --- | --- |
| 2B-1 | §5.2 | Axum + Tokio + SQLx + PostgreSQL fixture，可注入延遲、錯誤、取消、跨 worker | fixture 以固定版本建置；每個請求帶唯一測試 ID；注入行為可由測試腳本決定並有獨立真值紀錄 |
| 2B-2 | FR-203 | 內建探針登錄表：每個 adapter 宣告版本、符號、前置條件 | 版本或符號不符時拒絕啟用並回覆明確錯誤；不以函式名稱猜測 ABI（§5.1） |
| 2B-3 | FR-203、§5.1 P0 | 同步函式延遲探針 | 與 fixture 注入的已知延遲比對，誤差範圍寫入測試 |
| 2B-4 | FR-203、FR-205 | Axum／Hyper HTTP 延遲與狀態分佈 | 十批各 100 個並行請求的 agent 狀態碼分佈與客戶端真值一致；不讀取 body 與 headers |
| 2B-5 | FR-203、FR-205 | SQLx／PostgreSQL 慢查詢 | 測試注入的慢查詢被識別；只輸出正規化查詢指紋與耗時，SQL 參數不出現在任何輸出（canary 測試） |
| 2B-6 | SEC-06、NFR-04 | 內建探針套用既有配額、TTL、緊急停用 | 壓測下配額不被突破；停用後 5 秒內回收全部核心物件 |

## 2C 非同步關聯

| 項目 | 需求 | 工作內容 | 驗收條件 |
| --- | --- | --- | --- |
| 2C-1 | FR-204 | 區分 Future 建立、poll、ready、取消與 wall-clock | fixture 中每種事件有真值比對；取消的 Future 不被回報為完成 |
| 2C-2 | FR-204 | 依 D1 的機制取得 context ID | 跨 worker thread 的同一 request 關聯正確；沒有 context 時標示 unknown |
| 2C-3 | FR-205 | 同一 request 串聯 handler 與 DB span | 指定的慢查詢能從 request 找到對應 span |
| 2C-4 | §5.2 | 真實 Web 情境驗收 | 1,000 個請求、至少 100 個同時進行；至少 100 個獨立驗證的 async context 事件正確關聯；**零跨 request 錯配**；unknown 有明確計數；可關聯率 ≥ 95%（初始受支援 fixture）；報告可關聯比例與遺失比例 |
| 2C-5 | FR-205 | HTTP/2、多路復用、TLS、無 context | 各有測試證明不錯配；不能辨識即 unknown |

## 2D API 與管理

| 項目 | 需求 | 工作內容 | 驗收條件 |
| --- | --- | --- | --- |
| 2D-1 | FR-206 | 版本化 REST 與 OpenAPI：應用、build、symbols、probe、session、audit | OpenAPI 文件與實作有一致性測試；錯誤碼沿用 `ERROR_CODES` 契約（NFR-05） |
| 2D-2 | FR-206 | SSE 事件串流 | 事件有序號；斷線重連可從序號續傳；drop 與缺口有明確提示；慢客戶端受背壓限制且不影響 agent；只送出已授權、已脫敏資料 |
| 2D-3 | FR-209、SEC-01 | RBAC 與 OIDC | 未登入、角色不足、跨使用者存取 session 全部被拒；API 服務本身無高權限 |
| 2D-4 | FR-208、SEC-07 | Symbol Registry：上傳與註冊符號及 source revision | digest／Build ID 不符即拒絕；檔案大小與解析資源有上限；上傳內容在既有 parser 沙盒內解析；畸形輸入有負向測試 |
| 2D-5 | FR-209、SEC-08 | 稽核查詢、撤銷、保留與刪除策略 | 可依 actor、目標、時間查詢；到期資料依策略刪除並有測試；撤銷後進行中的 session 被終止並卸載 |
| 2D-6 | FR-209 | OTLP 匯出（選用） | 預設關閉；啟用時只輸出已脫敏事件，canary 測試通過 |
| 2D-7 | SEC-04 | 資料邊界 | ring buffer 原始資料不離開 agent；API、資料庫、日誌的 canary 掃描零命中 |

## 2E Dashboard

| 項目 | 需求 | 工作內容 | 驗收條件 |
| --- | --- | --- | --- |
| 2E-1 | FR-207 | Application／Process Explorer、Source Viewer、Variable Inspector | 只顯示 digest 相符的 source；可選行、欄位、TTL 並送出擷取 |
| 2E-2 | FR-207 | Request Timeline、Probe Manager、Audit | 2C-4 的慢查詢可在 Timeline 找到；可查閱狀態並取消 |
| 2E-3 | §5.3 | 主流程端到端測試 | 選 application／build → 查詢可用位置 → 顯示授權與可用性 → 擷取 → 即時查看事件與缺口 → 取消或到期，全程自動化 |
| 2E-4 | §5.3 | 狀態誠實性 | 無效值不顯示為 0；無事件顯示 no_hits；尚未卸載時不顯示已卸載；各有 UI 測試 |
| 2E-5 | FR-207、SEC-01 | UI 不能繞過 API 授權 | UI 的每個操作對應一個 2D API 呼叫；直接呼叫 API 的負向測試涵蓋 UI 隱藏的操作 |
| 2E-6 | §5.3 | 管理員檢視 | 可看到操作人、核准者、目標、計畫摘要、用量、終止原因 |
| 2E-7 | §8.2 | UI 斷線 | 瀏覽器斷線後 session 仍依 TTL 卸載 |

## 2F 發布門檻

| 項目 | 需求 | 驗收條件 |
| --- | --- | --- |
| 2F-1 | §9 Gate | Phase 1 全部測試在同一 commit 上回歸通過 |
| 2F-2 | NFR-03 | Axum HTTP fixture 的五組配對量測，環境與判定規則沿用 Phase 1 定案的結果 |
| 2F-3 | §8.2 | Phase 2 應用情境矩陣全數有測試：async poll／cancel、跨 thread、HTTP 併發、SQL 慢查詢、無 trace context、UI 斷線、RBAC |
| 2F-4 | NFR-07、SEC-09 | 未授權與 canary 負向測試零非預期成功；SBOM 與相依掃描更新 |
| 2F-5 | §9 | 每個 FR 對應到 PR、測試與證據；P1 延期項目列入 release notes |

## 建議的起手順序

1. 決定 D1–D6。D1、D2 影響架構，請優先。
2. 2A-1 與 2B-1 同時開始：前者延續 Phase 1 的 resolver，後者是 2B、2C 的共同基礎。
3. 2D-1、2D-3 可在 2A 進行時平行開發，先接上 Phase 1 既有的 session 操作。
