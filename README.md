# Wei的網路小工具 (net_swiss_knife)

<p align="center">
  <img src="net_swiss_knife.jpeg" width="128" alt="Wei的網路小工具圖示">
</p>

使用 **Rust + eframe/egui** 開發的桌面端網路檢測與障礙排除工具。

## 主要功能
- **本機概況**：即時檢視網卡狀態、流量與詳細 IP 組態
- **一鍵網路健檢**：5 關燈號定位（本機 IP → 內網閘道 → 外網 IP → DNS → HTTPS）
- **網路測速**：Cloudflare 內建下載測速與常用測速站延遲檢測
- **網路節點偵測**：Traceroute 追蹤與高延遲瓶頸節點標記
- **區域網路掃瞄**：IP、電腦名稱、作業系統推估、MAC、開放服務、一鍵 WoL 喚醒與 **Excel / CSV / PDF 匯出**
- **DNS 診斷**：多伺服器比對查詢與一鍵清除 DNS 快取
- **Ping 監控**：持續性 Ping 監控、即時延遲折線圖、抖動與遺失率統計
- **連線與工具**：Netstat 視覺化、ARP IP 衝突偵測與 MTU 路徑測試

## 自行編譯
```bash
cargo build --release
```

## 版權聲明
Copyright © 2026 林明緯 (新北市立正德國民中學). All Rights Reserved.

## 授權條款 (License)
本專案採用 [MIT License](LICENSE) 授權。
