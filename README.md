# Osint-Tor

**Open-Source OSINT & Digital Footprint Intelligence Tool**

Osint-Tor adalah proyek OSINT independen berbasis Python yang dikembangkan untuk tujuan edukasi, eksplorasi informasi publik, dan pembelajaran investigasi digital.

Proyek ini menyediakan dua antarmuka penggunaan:
- **CLI Mode** — antarmuka berbasis terminal.
- **GUI Mode** — antarmuka grafis berbasis Tkinter.

Osint-Tor masih dalam tahap pengembangan. Akurasi dan kelengkapan fiturnya belum sebanding dengan platform investigasi profesional seperti yang digunakan oleh BIN atau BSSN. Komunitas dipersilakan membantu mengembangkan, memperbaiki, dan meningkatkan proyek ini.

---

## Features

- OSINT berbasis informasi publik.
- Username footprint checking.
- IP address analysis.
- Domain dan DNS analysis.
- Web information collection.
- URL phishing risk analysis.
- Digital footprint investigation.
- Phone number information lookup.
- Image metadata / EXIF analysis.
- Export dan pengelolaan laporan.

*Catatan: Ketersediaan fitur dapat berbeda antara CLI dan GUI. Hasil analisis bersifat indikatif dan perlu diverifikasi secara manual.*

---

## Requirements

- Python 3.10 atau lebih baru.
- Git.
- Pip.
- Koneksi internet untuk fitur yang membutuhkan pengambilan data.
- Tkinter untuk menjalankan GUI.

## Installation

### Windows

Pastikan Python dan Git sudah terpasang.

Buka PowerShell atau Git Bash:

```bash
git clone https://github.com/Torx-oss/Osint-Tor.git
cd Osint-Tor
python -m venv .venv
```

Aktifkan virtual environment:

PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Git Bash:

```bash
source .venv/Scripts/activate
```

Instal dependensi:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Linux (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv python3-tk
git clone https://github.com/Torx-oss/Osint-Tor.git
cd Osint-Tor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Termux (Android)

```bash
pkg update && pkg upgrade
pkg install python git
git clone https://github.com/Torx-oss/Osint-Tor.git
cd Osint-Tor
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

GUI berbasis Tkinter ditujukan untuk desktop. Pada Termux, gunakan CLI.

---

## Usage

### CLI Mode

Jalankan:

```bash
python osintor.py
```

### GUI Mode

Jalankan:

```bash
python osintor-gui.py
```

---

## Project Structure

```text
Osint-Tor/
│
├── osintor.py
├── osintor-gui.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Contributing

Osint-Tor merupakan proyek open-source yang terbuka untuk kontribusi komunitas.

Kamu dapat membantu dengan:

1. Melaporkan bug melalui GitHub Issues.
2. Mengusulkan fitur baru.
3. Memperbaiki kode dan dokumentasi.
4. Meningkatkan akurasi dan stabilitas modul.
5. Mengirim Pull Request.

### Contribution Workflow

1. Fork repository.
2. Buat branch baru.
3. Lakukan perubahan.
4. Uji perubahan sebelum mengirim.
5. Buat Pull Request.

---

## Disclaimer

Osint-Tor dibuat untuk edukasi, penelitian, dan penggunaan yang sah.

- Gunakan hanya untuk tujuan yang legal dan bertanggung jawab.
- Hormati privasi dan ketentuan layanan sumber data.
- Jangan menggunakan hasil analisis sebagai satu-satunya dasar pengambilan keputusan.
- Pengembang tidak menjamin seluruh hasil pengumpulan data selalu akurat atau lengkap.

---

## License

Lisensi proyek belum ditetapkan. Ketentuan penggunaan, modifikasi, dan distribusi akan mengikuti lisensi yang dipilih oleh pemilik repository.

---

**Developed by Torx-oss**

*Explore. Analyze. Improve.*