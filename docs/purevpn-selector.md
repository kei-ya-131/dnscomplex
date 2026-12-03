# PureVPN 節點選擇

安裝器會提供 AI／CN 分流頁的 PureVPN 節點選擇器和選用的 HTTPS 登入服務。管理員啟用入口後，可登入 PureVPN 會員頁。每日更新沿用該瀏覽器工作階段，登入失效時保留上次的清單。

## 啟用 HTTPS 入口

在安裝 dnscomplex 的 Debian 主機上，準備 Chromium、Xvfb（含 `xvfb-run`）、xauth、x11vnc、websockify、noVNC、Node.js、`python3-bcrypt`、slirp4netns，以及已核對來源的 Caddy 執行檔與 Playwright `node_modules`。本頁的啟用腳本使用系統 Chromium。現有 PureVPN 服務已啟用時，保留原來的登入設定和工作階段。

新裝入口由 root 執行，代入本機管理 IPv4、管理子網和兩個相依檔案的路徑。管理頁使用自訂 HTTP 埠時，把該埠作為最後一個參數，預設為 8088。

```sh
/usr/local/share/dnscomplex/purevpn/install-portal.sh \
  "$LAN_IPV4" "$LAN_CIDR" "$CADDY_BINARY" "$PLAYWRIGHT_NODE_MODULES"
```

入口預設為 LAN 上的 HTTPS 8443。管理裝置須信任本機 Caddy CA。入口使用獨立的 `operator` 帳號，密碼由部署主機在 `/etc/dnscomplex-purevpn/operator-password` 產生，只有 root 可讀。純 HTTP 的管理頁會提供 HTTPS 入口連結。

## 選點與套用

在「AI／CN 分流」選擇地區或城市，以單一節點測試或啟動全量實測。測試使用現有 IKEv2 設定。AI 按實際服務探測結果推薦合格節點。CN 按實際出口驗證中國大陸地區。PureVPN 清單上的「中國」城市標籤不代表出口位於中國大陸；沒有通過驗證的節點時，選擇器會拒絕套用並保留現有 CN 設定。選擇套用後由各 profile 分開驗證候選隧道，失敗時保留或回復原本的出口設定。

如需核對 installer 是否包含目前的 PureVPN 程式碼，在 repo 執行 `python3 tools/embed_purevpn.py --check`。
