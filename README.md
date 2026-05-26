# GOUGU Packet Tracer: OSI Layer Network Simulator

## Daftar Isi

1. [Deskripsi Singkat](#deskripsi-singkat)
2. [Struktur Project](#struktur-project)
3. [Prerequisites & Setup](#prerequisites--setup)
   * [Prerequisites](#prerequisites)
   * [Setup](#setup)
4. [Cara Menjalankan Program](#cara-menjalankan-program)
   * [Menjalankan Program dengan `make`](#1-menjalankan-program-dengan-make)
   * [Menjalankan Program tanpa `make`](#2-menjalankan-program-tanpa-make)
5. [Daftar Periksa Pencapaian (Milestones)](#daftar-periksa-pencapaian-milestones)
6. [Pembagian Tugas](#pembagian-tugas)

## Deskripsi Singkat

GOUGU Packet Tracer: OSI Layer Network Simulator merupakan proyek pengembangan simulator jaringan berdasarkan arsitektur OSI layer yang dibangun tanpa menggunakan library jaringan bawaan. Simulator memiliki mekanisme komunikasi jaringan mulai dari Data Link Layer hingga Application Layer, termasuk protokol seperti Ethernet, ARP, IPv4, TCP/UDP, DHCP, DNS, dan HTTP. Simulator dijalankan melalui antarmuka CLI interaktif yang mendukung pembuatan topologi, pengiriman paket, routing, hingga simulasi layanan jaringan secara realistis.

## Struktur Project

```
tugas-besar-jarkom-gougupackettracer
├── bin/                          
│   └── magi                      
├── cmd/
│   └── magi/
│       └── main.go               
├── internal/                     
│   ├── cli/
│   │   └── cli.go                
│   ├── config/
│   │   └── loader.go             
│   ├── core/
│   │   ├── devices.go            
│   │   ├── interface.go          
│   │   ├── link.go               
│   │   ├── node.go               
│   │   └── packet.go             
│   ├── gui/
│   │   └── .gitkeep              # Placeholder folder GUI
│   ├── layer2/
│   │   ├── arp.go                
│   │   └── ethernet.go           
│   ├── layer3/
│   │   ├── icmp.go               
│   │   ├── ipv4.go               
│   │   ├── nat_helper.go         
│   │   ├── router.go             
│   │   ├── tcp_helper.go         
│   │   ├── traceroute.go         
│   │   └── udp_helper.go         
│   ├── layer4/
│   │   ├── tcp.go                
│   │   ├── tcp_socket.go         
│   │   └── udp.go                
│   ├── layer7/
│   │   ├── dhcp.go               
│   │   ├── dhcp_server.go        
│   │   ├── dns.go                
│   │   ├── dns_server.go         
│   │   ├── http.go               
│   │   ├── magi_socket.go        
│   │   └── service_manager.go    
│   ├── middleboxes/
│   │   └── nat.go                
│   └── utils/
│       ├── html.go               # Topology visualizer — GenerateHTML()
│       ├── template.html         # Interactive HTML graph template
│       ├── pc.png                # Host node icon
│       ├── router.png            # Router node icon
│       └── switch.png            # Switch node icon
├── test/                         
│   ├── acl_test_baseline.txt
│   ├── acl_test_icmp_deny_in.txt
│   ├── acl_test_icmp_deny_out.txt
│   ├── acl_test_tcp_http_deny_in.txt
│   ├── acl_test_udp_dns_deny_in.txt
│   ├── acl_topology.json
│   ├── frag_test.txt
│   ├── nat_test_clear_disable.txt
│   ├── nat_test_http.txt
│   ├── nat_test_pat.txt
│   ├── nat_topology.json
│   ├── nat_topology_pat.json
│   ├── test_no_route.json
│   └── topology2.json
├── Makefile                    
├── go.mod                        
├── topology.json                 
└── README.md                    
```

## Prerequisites & Setup

Program ini dibuat menggunakan bahasa pemrograman Go (versi minimal 1.21) tanpa menggunakan *library* eksternal pihak ketiga (hanya menggunakan pustaka standar Go), sehingga tidak memerlukan instalasi *dependencies* tambahan.

### Prerequisites

Pastikan Anda telah menginstal:
* **Go (Golang)** versi 1.21 atau yang lebih baru
* **GNU Make**

### Setup

1. Clone repository 
```bash
git clone https://github.com/labsister23/tugas-besar-jarkom-gougupackettracer.git
```

2. Pindah ke folder repository
```bash
cd tugas-besar-jarkom-gougupackettracer
```

## Cara Menjalankan Program

### 1. Menjalankan program dengan `make`
Di dalam repositori ini telah disediakan `Makefile` untuk mempermudah kompilasi dan eksekusi program. Buka terminal pada *root* repositori, lalu jalankan:

```bash
# Kompilasi dan jalankan program
make run

# Hanya mengompilasi program (hasil binary diletakkan di ./bin/magi)
make build

# Menjalankan seluruh unit testing
make test

# Membersihkan hasil kompilasi
make clean
```

### 2. Menjalankan program tanpa `make`
Jika sistem Anda tidak memiliki utilitas `make`, Anda dapat menjalankan perintah bawaan Go secara langsung:

```bash
# Menjalankan program langsung
go run ./cmd/magi

# Atau melakukan kompilasi manual terlebih dahulu
go build -o bin/magi ./cmd/magi
./bin/magi
```

Setelah program berhasil dijalankan, Anda akan masuk ke dalam mode *interactive prompt* simulator (**`Magi>`**). Di sini Anda dapat memuat konfigurasi JSON (seperti `topology.json`) dan mulai memberikan instruksi jaringan.

## Daftar Periksa Pencapaian (Milestones)

* [x] **Milestone 0: Fondasi Simulasi** - Pembuatan kelas fisik (*Interface*, *Link*), struktur dasar *Packet* yang mendukung konversi ke *byte* mentah, dan memuat topologi JSON.
* [x] **Milestone 1: Data Link Layer (L2)** - Implementasi *Ethernet Frame*, logika *Switching* (*VLAN-aware*), dan antrean IP Packet menggunakan *ARP Cache*.
* [x] **Milestone 2: Network Layer (L3)** - Implementasi resolusi *Longest Prefix Match Routing*, *Inter-VLAN Routing*, modifikasi parameter TTL, kalkulasi *Checksum* IPv4, dan pengiriman *ICMP Error Messages*.
* [x] **Milestone 3: Transport Layer (L4)** - Penyusunan *State Machine* TCP (*3-Way Handshake*, *Receive Buffers*, *4-Way Teardown*), protokol UDP, dan kalkulasi *Pseudo-Header*.
* [x] **Milestone 4: Application Layer (L7)** - Pembuatan *Wrapper API* `MagiSocket` untuk mengabstraksi komunikasi OS, serta perakitan layanan mandiri DHCP, DNS, dan server HTTP.
* [x] **Milestone 5: Fitur Bonus** - Implementasi fitur bonus pada IP Fragmentation, ACL, NAT/PAT, Dynamic Routing RIPv2, Topology Visualizer

## Pembagian Tugas

* **Niko Samuel Simanjuntak (13524029):** Milestone 1, Milestone 2, Milestone 3, Milestone 5 (ACL, Dynamic Routing RIPv2)
* **Aurelia Jennifer Gunawan (13524089):** Milestone 0, Milestone 2, Milestone 3, Milestone 4, Milestone 5 (IP Fragmentation)
* **Reinsen Silitonga (13524093):** Milestone 1, Milestone 2, Milestone 3, Milestone 4, Milestone 5 (NAT/PAT, Topology Visualizer)
* **Jingglang Galih Rinenggan (13524095):** Milestone 3, Milestone 4
