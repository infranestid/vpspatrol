# VPSPatrol Ansible Fleet Deployment

Folder ini menyediakan dua mode deployment untuk mengelola puluhan hingga ribuan VPS Linux:

## 1. Persiapan
1. Pastikan `VPSPATROL_ENROLLMENT_KEY` sudah diisi di `.env` server VPSPatrol (gunakan string acak panjang di produksi).
2. Salin `inventory.example.ini` menjadi `inventory.ini` lalu sesuaikan daftar host dan `vpspatrol_url`.
3. Disarankan menyimpan `vpspatrol_enrollment_key` menggunakan **Ansible Vault**:
   ```bash
   ansible-vault encrypt_string 'kunci-rahasia-anda' --name 'vpspatrol_enrollment_key'
   ```

## 2. Mode 1 — Push Agent Ringan + Auto-Enrollment *(Direkomendasikan)*
Menaruh 1 file bash script (~2 KB, 0 MB RAM idle) + cron job dengan **jitter menit acak per host**. Enrollment key **tidak disimpan** di disk VPS (hanya dipakai sekali saat registrasi pertama untuk memperoleh token Sanctum unik di `/etc/vpspatrol/token`).

```bash
ansible-playbook -i ansible/inventory.ini ansible/deploy-agent.yml
```

## 3. Mode 2 — Pure Agentless (`package_facts`)
Tidak meninggalkan file atau cron apa pun di VPS target. Ansible mengumpulkan daftar paket lewat SSH lalu mengirimnya dari control node ke `/api/v1/ingest`.

```bash
ansible-playbook -i ansible/inventory.ini ansible/agentless-scan.yml
```
