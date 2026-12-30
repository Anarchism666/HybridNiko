# HybridNiko 1.0

用繁體中文選單管理 Xray 的 **VLESS + XHTTP + REALITY** 節點。支援多帳號、網域與 IP 分流、Mihomo YAML 匯出、BBR + FQ 及選用的 Linux-NetSpeed 工具。

## VPS 快速安裝

[下載 hybridniko.sh](https://raw.githubusercontent.com/Anarchism666/HybridNiko/main/hybridniko.sh) · [檢視腳本](https://github.com/Anarchism666/HybridNiko/blob/main/hybridniko.sh) · [下載完整專案](https://github.com/Anarchism666/HybridNiko/archive/refs/heads/main.zip)

以 **root** 登入 VPS，在家目錄執行下方指令，然後選 **1 安裝**。

```bash
curl -fsSL --retry 3 https://raw.githubusercontent.com/Anarchism666/HybridNiko/main/hybridniko.sh -o hybridniko.sh && bash hybridniko.sh
```

首次安裝會從 **20000–65535** 隨機選一個可用的 TCP 埠。只需在防火牆和雲端安全組放行畫面所示的那一個埠。安裝完成後，輸入以下指令即可開啟管理選單。

```bash
hybridniko
```

一般使用者請將安裝指令末尾的 `bash hybridniko.sh` 改為 `sudo bash hybridniko.sh`，安裝後用 `sudo hybridniko` 開啟選單。本文其餘指令中的 `sudo` 在 root 下可省略。

<details>
<summary>選用另一種安裝方式，先驗證 SHA-256 再執行</summary>

上方單行指令會直接執行下載的腳本。若要先核對 HybridNiko 1.0 的摘要，請改用以下指令。校驗失敗時會停止安裝。

```bash
curl -fsSL --retry 3 https://raw.githubusercontent.com/Anarchism666/HybridNiko/main/hybridniko.sh -o hybridniko.sh &&
echo '40ef3c49678ea20be187dbe2452926466e9d8986eb864356cbc2ff19f9756a87  hybridniko.sh' | sha256sum -c - &&
bash hybridniko.sh
```

</details>

建議使用 Debian 12／13 或 Ubuntu 22.04／24.04 的 x86_64、arm64 VPS。缺少 curl 或 CA 憑證時，請先以 root 執行 `apt-get update && apt-get install -y curl ca-certificates`。

| 常用操作 | 選單 | 指令 |
| --- | --- | --- |
| 管理帳號 | 2 | `sudo hybridniko accounts` |
| 設定分流 | 3 | `sudo hybridniko routes` |
| 重新抽選入口埠 | 4 | `sudo hybridniko endpoint`，在埠提示輸入 `r` |
| 匯出每個帳號的 YAML | 15 | `sudo hybridniko yaml --all` |
| 查詢 BBR 狀態 | 17 | `sudo hybridniko bbr status` |
| 第三方網路工具 | 18 | `sudo hybridniko netspeed` |

## 安裝步驟

需要 Python 3.10 以上、systemd 249 以上、正常系統時間，以及能透過 HTTPS 連到 GitHub API 和 Releases 的網路環境。Debian／Ubuntu 缺少 Python 時可依提示安裝。

1. 執行上方快速安裝指令，或在已下載腳本的目錄中執行 `sudo bash hybridniko.sh`。
2. 選「1 安裝」。路徑前綴可填 dncc 以取得 /dnccxHTTP，留白會隨機產生四個小寫字母再加 xHTTP。輸入既有完整路徑時會避免重複加入後綴。服務端使用 auto，不填 Vision flow。
3. 腳本下載 Xray 穩定版及 Geo 資料。首個 UUID 留白即可隨機建立，帳號名稱預設為 UUID 第一段。VPS 位址可填公網 IP 或直連網域，留白則透過 Cloudflare HTTPS 查詢 IPv4，失敗再試 IPv6。若有 NAT 或出口代理，請確認實際公網入口，不要填一般 CDN 代理位址。
4. 首次安裝自動從 20000–65535 抽選可綁定的 TCP 埠，最多檢查 128 個候選。REALITY 目標可填網域或網域:埠，目標預設埠為 443。留白從候選中隨機抽選並檢查 TLS 1.3、HTTP/2 及憑證，失敗會換站重試。目標不可指向本機。
5. 可在互動終端用 OpenSSL 匯入既有 REALITY 私鑰，按 Enter 則由 Xray 隨機生成。請確認畫面所示的地址、埠、路徑與目標，輸入 y 套用。核心會檢查伺服器與客戶端設定，再啟動服務。裝好後畫面含每個帳號的連結及 YAML，請勿公開。
6. 防火牆提示預設不修改。可選 1 僅放行 TCP 或 2 同時放行 TCP／UDP。UFW 檢查作用中規則，firewalld 使用預設區域並分別設定即時和永久規則，netfilter-persistent 使用 IPv4 iptables，另行確認才保存整套規則。雲端安全組、IPv6 及其他防火牆請獨立核對。入口僅需所選 TCP 埠，不需開整個區間。換埠、回復和卸載不會清除外部防火牆規則。
7. 用支援 XHTTP 和 REALITY 的客戶端匯入。先執行 `sudo hybridniko check`，再執行 `sudo hybridniko probe`，最後從外部網路實測。兩端系統時間差應小於 70 秒。

## 管理與檢查

| 指令 | 用途 |
| --- | --- |
| `sudo hybridniko` | 繁中選單。一次只能開一個管理程序 |
| `sudo hybridniko status` | 查看核心、入口和服務狀態 |
| `sudo hybridniko accounts` / `sudo hybridniko link` | 管理帳號、重設個別 UUID 與 Short ID、匯出連結和 QR Code |
| `sudo hybridniko routes` | 管理分流、出口與 DNS。確認後儲存並重啟 |
| `sudo hybridniko endpoint` / `sudo hybridniko rotate` | 修改入口或輪替金鑰。變更後重新匯入節點 |
| `sudo hybridniko check` | 用現有核心檢查設定、目標 TLS 及本機監聽 |
| `sudo hybridniko probe` | 以指定帳號透過本機臨時客戶端連回服務，請求 https://example.com/。會短暫開放本機回環 SOCKS 埠 |
| `sudo hybridniko logs` | 查看最近 60 筆服務日誌 |
| `sudo hybridniko start` / `stop` / `restart` | 控制服務。stop 不取消開機啟動 |
| `sudo hybridniko update` | 下載穩定核心及 Geo 資料，不更新管理程式 |
| `sudo hybridniko rollback` | 整體切回上次成功版本，輸入 ROLLBACK 確認 |
| `sudo hybridniko reinstall` | 重裝並沿用或逐項調整既有設定 |
| `sudo hybridniko uninstall` | 輸入 DELETE 刪除受管理服務、兩版資料及快捷指令 |

本機握手成功仍需用另一個網路測試 VPS 公網入口。若測試帳號封鎖了 example.com，或出口無法連線，握手測試可能失敗。排查時先執行 check，再檢查分流及日誌。不要公開包含帳號、目的地或密鑰的日誌。

## 匯出 Mihomo／Clash YAML

主選單選 15，或執行 `sudo hybridniko yaml`。選 1 可顯示或儲存指定帳號，選 2 會按帳號分檔儲存。請使用支援 XHTTP 與 REALITY 的 Mihomo 核心。

```bash
# 把 main 換成實際帳號名稱，只輸出該節點
sudo hybridniko yaml main
# 每個帳號儲存一份 YAML，終端機僅列出檔案路徑
sudo hybridniko yaml --all
```

- 每份是從 type 到 reality-opts 的節點片段，使用兩層縮排。按需要放在既有 proxies 清單的節點名稱下，與其他節點欄位對齊。片段不含 name、proxies、mode、策略群組或規則，不能直接當完整的 Clash 設定檔。
- 固定輸出 `udp: true`、`tls: true`，以及 `reality-opts` 下的 `support-x25519mlkem768: true`。伺服器 XHTTP 使用 auto，YAML 省略 mode，即使分享連結另選模式也不增加該欄位。IPv6 位址及可能被解析為數字的 Short ID 使用引號保留原字串。
- 預設建立帳號或於主選單 2 → 3 重設時，隨機產生 UUID v4 與 8 位元組 Short ID。新增帳號不會更換其他帳號的憑證。預設安裝時由 Xray 生成 REALITY 金鑰對，主選單 5 可重新產生。所有帳號共用伺服器公鑰，輪替後所有帳號均需重新匯出。私鑰不寫入 YAML。
- 匯出只讀取目前生效的設定，不會重啟服務或更換密鑰。檔案儲存在 /root/hybridniko-exports/，目錄權限 0700、檔案 0600，檔名含帳號和隨機後綴。舊匯出檔不會自動更新或隨卸載刪除，請在使用後自行妥善移除。
- 欄位參考 [Mihomo 傳輸層設定](https://wiki.metacubex.one/config/proxies/transport/#xhttp-opts) 和 [REALITY 設定](https://wiki.metacubex.one/config/proxies/tls/#reality-opts)。

## 分流示例

新裝會初始化 gstatic.com、googleapis.com、googleapis.cn 的直連規則，可在分流選單調整。主選單第 3 項進入分流。每次操作回到主選單，下一個步驟再進入第 3 項。先新增出口，再建規則。使用內建 direct、ipv4、ipv6、block 時可以直接建規則。

| 要達成的結果 | 分流選單操作 |
| --- | --- |
| 只讓某帳號走指定 SOCKS5 | 第 7 項建立出口，填上游位址與埠，再以第 1 項選「只按帳號分流」，填帳號、選該出口 |
| 指定網域優先走 IPv6 | 第 1 項選「網域」，填 example.org,full:www.example.net，帳號留白，選 ipv6 |
| 封鎖一組網域 | 第 1 項選「網域」，輸入網域或 geosite 分類，出口選 block |
| 指定 IP 範圍走 WARP | 第 8 項匯入既有 WireGuard 設定，再以第 1 項選 IP／CIDR，填 CIDR 或 geoip:us，選剛建立的出口 |
| 指定 DNS | 第 11 項輸入網域與公用 DNS IP，使用 UDP 53。第 12 項移除 |
| 特定網域交給既有 SNI 反向代理 | 第 9 項設定反向代理公網 IP 和埠，再建網域規則指向它。請求原有的 TLS SNI 由上游解讀 |
| 其餘流量統一走一個出口 | 第 5 項修改預設出口，既有規則保留 |

- 先封鎖常見私有、回環及鏈路本地位址，接著套用可切換的 BitTorrent 辨識封鎖，再依自訂順序比對，第一條命中即停止。第 3 項可調整順序。加密或未辨識的 BT 不保證攔截。
- 同類多個條件用逗號分隔，符合任一值即可。設定帳號限制時須同時符合目的地和帳號。移除使用中的帳號或出口前，先修改引用規則。帳號名稱統一轉小寫。
- example.org 包含子網域，full:example.org 僅限精確網域。支援 geosite:youtube、geoip:us 和標準 CIDR。分類是否存在以下載的資料檔為準。核心檢查失敗時不套用。
- ipv4／ipv6 限制網域解析的位址族，不會將既有 IP 轉換為另一種位址。伺服器及目的地都需具備對應網路連通性。
- 使用 IPOnDemand，分流時 VPS 可能先做 DNS 查詢，即使後續走遠端代理。DNS 分流控制 Xray 內建解析，不接管客戶端的 DNS、DoH 或系統 DNS。未匹配時使用 VPS 系統解析。
- WARP 不會自動註冊或安裝。可使用已有的 SOCKS5 代理，或匯入單一 Interface、單一 Peer 的 WireGuard .conf。需要 PrivateKey、Address、PublicKey、Endpoint 和 AllowedIPs，可選三位元組 Reserved。請確定 AllowedIPs 涵蓋所需目的地，並將來源檔設為僅 root 可讀。腳本不執行 PostUp 等掛鉤。隧道內解析使用 .conf 的 DNS 或 Xray 預設，指定 IPv4 或 IPv6 則由 Xray 先解析。
- SOCKS5 本身不加密。建議使用本機、可信私網或既有加密隧道中的上游。SNI 轉發只將流量導向已有的反向代理，請按特定域名使用。

## 第 17 項 · 內建 BBR + FQ

首次完成互動安裝後可選擇是否進入此選單，直接按 Enter 略過。只想啟用 BBR + FQ 時，使用本項即可。這是全機設定，會影響其他服務的新 TCP 連線。

| 指令 | 行為 |
| --- | --- |
| `sudo hybridniko bbr` | 顯示狀態並開啟繁中選單 |
| `sudo hybridniko bbr status` | 顯示核心版本、預設與已註冊的擁塞控制算法、預設佇列。如果有 tc，也列出各介面實際佇列 |
| `sudo hybridniko bbr enable` | 確認後嘗試載入 tcp_bbr、sch_fq，檢查 BBR 支援，備份原值，設定與驗證兩項 sysctl 並寫入開機設定 |
| `sudo hybridniko bbr restore` | 顯示備份值，確認後還原兩項預設，移除本工具管理的開機檔。已載入的模組不強制卸載 |

- 將 net.ipv4.tcp_congestion_control 設為 bbr，net.core.default_qdisc 設為 fq。透過 /etc/sysctl.d/99-hybridniko-bbr.conf 及 /etc/modules-load.d/hybridniko-bbr.conf 持久化。只讀寫這兩項，不覆寫 /etc/sysctl.conf，不執行全域 sysctl 重載，不更換核心或重啟 VPS。
- 首次備份位於 /var/lib/hybridniko-bbr/original.json。重複啟用會保留最初備份。已由其他工具啟用相同預設時，不接管既有設定，也不保證對方已持久化。其他工具改動預設或管理檔時，先核對衝突，避免強行覆寫。
- 核心不支援、容器無權限或設定檔不可寫時會報錯。中途失敗會嘗試還原。卸載時可選擇保留設定，之後仍可用 `sudo bash hybridniko.sh bbr restore` 還原。
- 這些是預設值，不強制重置現有連線或網卡佇列。多佇列網卡可能顯示 mq，虛擬介面可能顯示 noqueue。重開機後請再查狀態，確認沒有其他設定覆蓋它們。實際吞吐量取決於線路和負載。

## 第 18 項 · 第三方 Linux-NetSpeed

`sudo hybridniko netspeed` 會顯示來源和影響。輸入大寫 TCPX 才會下載並以 root 啟動互動選單，直接按 Enter 返回。第三方工具沿用上游介面語言。固定版本中第 20 項是 BBR + FQ，第 32 項是系統網路優化，第 92 項是 DD 重裝系統，可能清除全部資料。單純開啟 BBR 不需要選擇 DD 或換核心。

1. 先做 VPS 快照並確認能使用主機商的救援控制台。若要改由第三方管理擁塞控制，先用第 17 項還原，避免兩套開機設定衝突。
2. 入口固定為 [ylx2016/Linux-NetSpeed v100.0.6.16](https://github.com/ylx2016/Linux-NetSpeed/blob/df15bd83fc75e28e31b194df879c091960053637/tcpx.sh)，SHA-256 為 `3d0754d1f867d4b080a302f33d67d0786c1b7862d4ac44b3dfc68f48e7531f8f`。驗證摘要並通過 bash -n 才啟動。校驗範圍僅限入口腳本，後續更新和下載由第三方自行管理。
3. 上游會嘗試自安裝到 /usr/local/bin/tcpx。若已存在不同版本，HybridNiko 停止以免覆寫。第三方按選項可能改動核心、開機設定、系統與網路參數，請先閱讀提示。HybridNiko 的 BBR 還原、Xray 回復及卸載均不會撤銷第三方操作。

## 檔案及回復

- 服務位於 /etc/systemd/system/hybridniko.service，管理程式位於 /usr/local/bin/hybridniko。/opt/hybridniko/rev-* 內含核心、Geo 資料、state.json 和 config.json。最後兩者含憑證，權限為 0600。服務使用 DynamicUser、LoadCredential 和低埠綁定能力。
- 官方 ZIP 以 GitHub Release API 提供的 SHA-256 比對，沒有摘要或比對失敗會停止。摘要和壓縮檔均來自 GitHub，此檢查無法替代獨立簽章驗證。
- 套用前以 xray run -test 驗證新設定。每次成功變更會重啟服務並保留上一版。舊版含密鑰和已刪除帳號，回復可能重新啟用它們。服務啟動或監聽失敗時會嘗試還原，無法涵蓋斷電或磁碟損毀。不要直接編輯自動產生的設定。
- 這是獨立實作，聚焦 Xray 的單一 XHTTP REALITY 入口。沒有 mack-a 自動遷移、sing-box、公開訂閱站、自動申請憑證或 WARP 帳號申請。

## 開發驗證

```bash
bash -n hybridniko.sh
bash hybridniko.sh selftest
python3 test_hybridniko.py
# 選用，使用已安裝的受信任 Xray 執行兩端的設定解析測試
python3 test_hybridniko.py --core /absolute/path/to/xray
```

離線測試使用暫存目錄，模擬下載與 systemd 操作，不會安裝服務。實機安裝後可再執行 sudo hybridniko check 和 sudo hybridniko probe。

## 參考

- [mack-a/v2ray-agent](https://github.com/mack-a/v2ray-agent) 的功能分類與選單流程
- [Xray-core 發行檔](https://github.com/XTLS/Xray-core/releases) 及 [設定解析原始碼](https://github.com/XTLS/Xray-core/tree/v26.12.22/infra/conf)
- [REALITY](https://github.com/XTLS/REALITY)、[XHTTP](https://github.com/XTLS/Xray-core/discussions/4113) 與 [分享連結格式](https://github.com/XTLS/Xray-core/discussions/716)
