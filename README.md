# MAGI System: OSI Layer Network Simulator

## Deskripsi Singkat

Magi System: OSI Layer Network Simulator merupakan proyek pengembangan simulator jaringan berdasarkan arsitektur OSI layer yang dibangun tanpa menggunakan library jaringan bawaan. Simulator mmeiliki mekanisme komunikasi jaringan mulai dari Data Link Layer hingga Application Layer, termasuk protokol seperti Ethernet, ARP, IPv4, TCP/UDP, DHCP, DNS, dan HTTP. Simulator dijalankan melalui antarmuka CLI interaktif yang mendukung pembuatan topologi, pengiriman paket, routing, hingga simulasi layanan jaringan secara realistis.

## Prerequisites & Setup

* **Bahasa Pemrograman:** Go
* Pilihan bahasa pemrograman memengaruhi *Language Multiplier* pada penilaian akhir.
* Penggunaan *Large Language Models* (LLM) diizinkan sebagai asisten belajar, namun setiap baris kode wajib dipahami seutuhnya.
* Gagal menjelaskan alur eksekusi saat demonstrasi akan dianggap sebagai plagiarisme.
* **DILARANG** menggunakan API jaringan bawaan sistem operasi atau *library* simulasi jaringan pihak ketiga.

## Cara Menjalankan Program

* [Jelaskan langkah-langkah instalasi *dependencies* jika ada kelompok Anda menggunakan *library* eksternal khusus untuk antarmuka/visualisasi]
* Simulator diwajibkan menyediakan sebuah `Makefile` atau skrip `run.sh` di *root repository*.
* Asisten hanya akan mengeksekusi perintah `make run` atau `./run.sh` untuk memulai CLI Simulator.
* Program tidak boleh berhenti secara otomatis, melainkan harus masuk ke mode *interactive prompt* (contoh: `Magi>`) untuk memuat konfigurasi JSON dan menerima instruksi jaringan.

## Daftar Periksa Pencapaian (Milestones)

* [x] **Milestone 0: Fondasi Simulasi** - Pembuatan kelas fisik (*Interface*, *Link*), struktur dasar *Packet* yang mendukung konversi ke *byte* mentah, dan memuat topologi JSON.
* [x] **Milestone 1: Data Link Layer (L2)** - Implementasi *Ethernet Frame*, logika *Switching* (*VLAN-aware*), dan antrean IP Packet menggunakan *ARP Cache*.
* [x] **Milestone 2: Network Layer (L3)** - Implementasi resolusi *Longest Prefix Match Routing*, *Inter-VLAN Routing*, modifikasi parameter TTL, kalkulasi *Checksum* IPv4, dan pengiriman *ICMP Error Messages*.
* [x] **Milestone 3: Transport Layer (L4)** - Penyusunan *State Machine* TCP (*3-Way Handshake*, *Receive Buffers*, *4-Way Teardown*), protokol UDP, dan kalkulasi *Pseudo-Header*.
* [x] **Milestone 4: Application Layer (L7)** - Pembuatan *Wrapper API* `MagiSocket` untuk mengabstraksi komunikasi OS, serta perakitan layanan mandiri DHCP, DNS, dan server HTTP.
* [x] **Milestone 5: Fitur Bonus** - Implementasi fitur bonus pada IP Fragmentation, ACL, NAT/PAT

## Pembagian Tugas

* **Niko Samuel Simanjuntak (13524029):** Milestone 1, Milestone 2, Milestone 3, Milestone 4, Milestone 5 (ACL)
* **Aurelia Jennifer Gunawan (13524089):** Milestone 0, Milestone 2, Milestone 3, Milestone 4, Milestone 5 (IP Fragmentation)
* **Reinesn Silitonga (13524093):** Milestone 1, Milestone 2, Milestone 3, Milestone 4, Milestone 5 (NAT/PAT)
* **Jingglang Galih Rinenggan (13524095):** Milestone 3, Milestone 4, MIlestone 5 (GUI)
