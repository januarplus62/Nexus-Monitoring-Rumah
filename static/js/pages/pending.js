// Pages whose backend engine is not built yet. They say so plainly instead of showing fake controls or data.
import { h, clear, pageHead, notice } from "../core.js";

const INFO = {
  firewall: ["Firewall Management", "keterbatasan tercatat — diputuskan administrator 2026-12-14",
    "Pemblokiran perangkat (nftables) tidak diimplementasikan; NEXUS tidak mengubah firewall server. Blokir perangkat lewat router " +
    "(daftar MAC / kontrol klien). Catatan: server ini bukan gateway jaringan, sehingga firewall di server ini tidak dapat menghentikan lalu lintas antar perangkat lain."],
  reports: ["Reports", "keterbatasan tercatat — di luar 15 tahap",
    "Laporan terjadwal dan ekspor PDF/Excel belum diimplementasikan. Ekspor CSV sudah tersedia di halaman Device Management, CCTV, Traffic, dan Security Center."],
};

export function render(root, { page }) {
  const [title, stage, text] = INFO[page.path] || [page.title, "", "Belum tersedia."];
  clear(root, pageHead(title), notice(h("span", {}, h("strong", {}, `Belum tersedia (${stage}). `), text), "warn"));
}
