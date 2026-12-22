# PureVPN 節點選擇

安裝器會提供 AI／CN 分流頁的 PureVPN 節點選擇器和選用的 HTTPS 登入服務。管理員啟用入口後，可登入 PureVPN 會員頁。每日更新沿用該瀏覽器工作階段，登入失效時保留上次的清單。

## 啟用 HTTPS 入口

在安裝 dnscomplex 的 Debian 主機上，準備 Chromium、Xvfb（含 `xvfb-run`）、xauth、x11vnc、websockify、noVNC、Node.js、`python3-bcrypt`、slirp4netns，以及已核對來源的 Caddy 執行檔與 Playwright `node_modules`。本頁的啟用腳本使用系統 Chromium。現有 PureVPN 服務已啟用時，保留原來的登入設定和工作階段。

先以 `DNSCOMPLEX_WEB_TLS_MODE=external`、本機管理 IPv4 及 HTTPS 埠 `8443` 安裝或設定 dnscomplex。新裝入口由 root 執行，代入本機管理 IPv4、管理子網和兩個相依檔案的路徑。私有的 loopback HTTP 上游預設埠為 8088，使用自訂埠時把該埠作為最後一個參數。

```sh
/usr/local/share/dnscomplex/purevpn/install-portal.sh \
  "$LAN_IPV4" "$LAN_CIDR" "$CADDY_BINARY" "$PLAYWRIGHT_NODE_MODULES"
```

入口部署在 LAN 上的 HTTPS 8443。管理裝置須信任本機 Caddy CA。PureVPN 登入框使用獨立的 `operator` 帳號，密碼由部署主機在 `/etc/dnscomplex-purevpn/operator-password` 產生，只有 root 可讀。從分流頁手動展開登入框後才載入入口。

現有入口升級時，以 `/usr/local/share/dnscomplex/purevpn/relay.Caddyfile` 和同目錄的 `dnscomplex-purevpn-https.service` 為新版範本，比對現行 Caddyfile 及 systemd 設定。保留原有代理參數、憑證及登入資料。管理上游應為 `127.0.0.1:<DNSCOMPLEX_WEB_PORT>`。檢驗代理設定及 HTTPS 登入後，再確認 `/adguard/` 同源內嵌及 `/purevpn/` 的登入挑戰。

## 選點與套用

在「AI／CN 分流」選擇地區或城市，以單一節點測試或啟動全量實測。測試使用現有 IKEv2 設定。AI 按實際服務探測結果推薦合格節點。CN 按實際出口驗證中國大陸地區。PureVPN 清單上的「中國」城市標籤不代表出口位於中國大陸；沒有通過驗證的節點時，選擇器會拒絕套用並保留現有 CN 設定。選擇套用後由各 profile 分開驗證候選隧道，失敗時保留或回復原本的出口設定。

如需核對 installer 是否包含目前的 PureVPN 程式碼，在 repo 執行 `python3 tools/embed_purevpn.py --check`。

## v0.5.0 工作階段與入口升級

既有入口先確認沒有進行中的收集或登入，在完成主程式升級後以 root 執行。保留原有 HTTPS 來源設定、瀏覽器目錄及帳密。若檢查失敗，從顯示的備份目錄還原兩個檔案並重啟服務。

```bash
set -e
backup=$(mktemp -d /var/backups/dnscomplex-portal.XXXXXX)
echo "$backup"
cp -p /opt/dnscomplex-purevpn/purevpn_{server.py,collect.cjs} "$backup/"
install -m 0644 /usr/local/share/dnscomplex/purevpn/purevpn_{server.py,collect.cjs} /opt/dnscomplex-purevpn/
systemctl restart dnscomplex-purevpn
systemctl is-active dnscomplex-purevpn
```

會員帳密為選填，儲存在專用服務帳號的 `membership.json`，權限為 0600，主機管理員可讀。儲存後服務每小時檢查上次登入時間，達四小時便嘗試確認官方工作階段。每日清單更新仍然獨立執行。供應商可能要求額外驗證，登入失敗後請手動完成驗證或更正帳密。已啟用地區分流時，管理首頁亦會提示。登入確認後畫面會自動收起，清單完成前保留舊資料。
