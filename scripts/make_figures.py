#!/usr/bin/env python3
"""Generate the five PCL-AKA manuscript figures from benchmark measurements."""
import argparse
from pathlib import Path
import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "figs"
B = None


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path,
        default=REPO_ROOT / "impl" / "pcl_aka_bench_result_v2.json",
        help="Benchmark JSON (default: archived repository measurements).",
    )
    parser.add_argument(
        "--outdir", type=Path, default=REPO_ROOT / "figs",
        help="Directory for PDF and PNG figures (default: repository figs/).",
    )
    return parser.parse_args()


plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Helvetica", "Arial"],
    "font.size": 9.2,
    "axes.titlesize": 10.0,
    "axes.labelsize": 9.0,
    "xtick.labelsize": 8.0,
    "ytick.labelsize": 8.0,
    "legend.fontsize": 7.9,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

C_BLUE   = "#1f5a99"
C_TEAL   = "#1b9e77"
C_ORANGE = "#d95f02"
C_PURPLE = "#7570b3"
C_RED    = "#c0392b"
C_GRAY   = "#596573"
C_LIGHT  = "#eef3f8"
C_WARM   = "#fdf2e9"
C_GREENL = "#eafaf1"

def save_fig(fig, name):
    fig.savefig(OUT_DIR / f"{name}.pdf", bbox_inches="tight", dpi=300)
    fig.savefig(OUT_DIR / f"{name}.png", bbox_inches="tight", dpi=200)
    plt.close(fig)
    print("Saved:", name)

# Fig 1: System architecture and threat surfaces (16 verified lemmas).
def make_fig1():
    fig, ax = plt.subplots(figsize=(10.8, 4.9))
    ax.set_xlim(0, 11.4)
    ax.set_ylim(0, 5.5)
    ax.axis("off")

    def box(x, y, w, h, title, lines, fc, ec):
        p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.12",
                           facecolor=fc, edgecolor=ec, linewidth=1.4)
        ax.add_patch(p)
        ax.text(x + w/2, y + h - 0.22, title, ha="center", va="top",
                fontsize=9.2, fontweight="bold", color=ec)
        ax.text(x + w/2, y + h - 0.56, "\n".join(lines), ha="center", va="top",
                fontsize=7.3, color="#1f1f1f", linespacing=1.42)

    box(0.18, 1.65, 3.05, 2.70, "IoT Terminal Device (D)",
        ["Hardware: SRAM-PUF (c_D -> R_D)",
         "Fuzzy extractor: FE.Rep(R'_D, P_D)",
         "NVM: (ID_D, c_D, P_D, W_D, ct_D)",
         "ct_D = t_D XOR H_mask(R_D)",
         "Plaintext secret in NVM: 0 bytes",
         "Zeroizes RAM secrets after AKA"],
        C_LIGHT, C_BLUE)

    box(4.65, 1.75, 2.65, 2.50, "Security Gateway (G)",
        ["Certificateless pair (sk_G, PK_G)",
         "Caches public PK_D only",
         "Zero secret CRP storage",
         "NAXOS-3-DH + domain-sep KDF",
         "Derives SK ('sess') & kc ('conf')",
         "Zeroizes e_G & kc after AKA"],
        C_GREENL, C_TEAL)

    box(8.45, 1.75, 2.75, 2.50, "Offline KGC (Setup Only)",
        ["Holds master key mk, pub P_pub",
         "Issues partial key (W_i, t_i) once",
         "Never observes c_D, R_D, or x_D",
         "Zero CRP database (0 bytes)",
         "Escrow-free against passive KGC",
         "OFFLINE during all AKA runs"],
        C_WARM, C_ORANGE)

    ax.annotate("", xy=(4.56, 3.00), xytext=(3.32, 3.00),
                arrowprops=dict(arrowstyle="<->", color=C_RED, lw=1.8))
    ax.text(3.94, 3.16, "Open Wireless\n(Dolev-Yao)", ha="center", va="bottom",
            fontsize=7.6, fontweight="bold", color=C_RED)
    ax.text(3.94, 2.84, "3-msg\nNAXOS-3-DH\n(170 B cached)", ha="center", va="top",
            fontsize=7.0, color="#333333")

    ax.annotate("", xy=(8.36, 3.00), xytext=(7.39, 3.00),
                arrowprops=dict(arrowstyle="<->", color=C_GRAY, lw=1.3, ls="--"))
    ax.text(7.875, 3.16, "Secure\nEnroll\n(Once)", ha="center", va="bottom",
            fontsize=7.2, color=C_GRAY)

    arr = FancyArrowPatch((1.70, 4.44), (9.82, 4.35),
                          connectionstyle="arc3,rad=-0.10",
                          arrowstyle="<->", linestyle="--",
                          color=C_GRAY, linewidth=1.2, mutation_scale=11)
    ax.add_patch(arr)
    ax.text(5.76, 5.20, "One-Time Secure Enrollment: (ID_D, X_D) <-> (W_D, t_D); KGC Remains Offline Thereafter",
            ha="center", va="center", fontsize=7.9, color=C_GRAY, style="italic")

    ax.plot([0.18, 11.20], [1.28, 1.28], color=C_RED, lw=0.9, ls=":", alpha=0.65)
    ax.text(5.70, 1.38, "Handshake Adversary Surfaces Formalized in Tamarin (Honest Enrollment, 16 Verified Lemmas)",
            ha="center", va="bottom", fontsize=7.7, fontweight="bold", color="#922b21")

    threats = [
        ("T1: NVM Theft\n(RevNVM -> Anti-Clone)", 0.18, 2.08),
        ("T2: Passive KGC Leak\n(RevKGC -> Escrow-Free)", 2.42, 2.08),
        ("T3: Ephemeral Leak\n(RevEph -> Bilateral ESL)", 4.66, 2.08),
        ("T4: Long-Term / SK Leak\n(RevGW/PUF/SK -> PFS, KCI)", 6.90, 2.08),
        ("T5: Active MITM\n(Cross-GW & Replay)", 9.14, 2.06),
    ]
    for label, x0, w0 in threats:
        p = FancyBboxPatch((x0, 0.18), w0, 0.88, boxstyle="round,pad=0.05,rounding_size=0.08",
                           facecolor="#fdedec", edgecolor=C_RED, linewidth=1.0)
        ax.add_patch(p)
        ax.text(x0 + w0/2, 0.62, label, ha="center", va="center", fontsize=7.2, color="#7b241c")

    save_fig(fig, "fig1_arch")

# Fig 2: Protocol Sequence Diagram (exact domain labels matching Algorithm 2 & C)
def make_fig2():
    fig, ax = plt.subplots(figsize=(10.6, 6.4))
    ax.set_xlim(0, 11.0)
    ax.set_ylim(0, 7.6)
    ax.axis("off")

    def hdr(cx, label, fc, ec):
        p = FancyBboxPatch((cx - 1.55, 6.95), 3.10, 0.52, boxstyle="round,pad=0.05,rounding_size=0.08",
                           facecolor=fc, edgecolor=ec, lw=1.4)
        ax.add_patch(p)
        ax.text(cx, 7.21, label, ha="center", va="center", fontsize=9.4, fontweight="bold", color=ec)
        ax.plot([cx, cx], [0.20, 6.93], color=ec, lw=1.2, ls="--", alpha=0.50)

    hdr(2.35, "IoT Device (D)", C_LIGHT, C_BLUE)
    hdr(8.65, "Security Gateway (G)", C_GREENL, C_TEAL)

    def note(x, y, w, h, text, fc, ec):
        p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.07",
                           facecolor=fc, edgecolor=ec, lw=1.0)
        ax.add_patch(p)
        ax.text(x + 0.12, y + h/2, text, ha="left", va="center", fontsize=7.4, color="#1a1a1a", linespacing=1.36)

    note(0.15, 5.38, 5.15, 1.38,
         "1. Device D: PUF reconstruction & NAXOS-3-DH init\n"
         "  R_D = FE.Rep(PUF(c_D), P_D);   x_D = H_sk(R_D) in Z_n^*\n"
         "  t_D = ct_D XOR H_mask(R_D);   sk_D = (x_D + t_D) mod n\n"
         "  e_D <-$ {0,1}^256;  e_D^ = H_eph(e_D, sk_D);  E_D = e_D^ * G",
         C_LIGHT, C_BLUE)

    ax.annotate("", xy=(8.60, 4.98), xytext=(2.40, 4.98),
                arrowprops=dict(arrowstyle="-|>", color=C_BLUE, lw=1.7))
    ax.text(5.50, 5.08, "M1 = < ID_D, ID_G, [W_D], E_D, TS_D >   (69 B cached / 102 B online)",
            ha="center", va="bottom", fontsize=7.9, fontweight="bold", color=C_BLUE)

    note(5.55, 3.02, 5.30, 1.72,
         "2. Gateway G: Validate, 3-DH & domain-separated KDF\n"
         "  Check ID_G, |TS_now - TS_D| <= dT, E_D in G\\{O}; load/recon PK_D\n"
         "  e_G <-$ {0,1}^256;  e_G^ = H_eph(e_G, sk_G);  E_G = e_G^ * G\n"
         "  K1 = e_G^ * E_D,   K2 = e_G^ * PK_D,   K3 = sk_G * E_D\n"
         "  tr = <ID_D, ID_G, [W_D, W_G], E_D, E_G, TS_D, TS_G>\n"
         "  SK = H('sess'||K1||K2||K3||tr);  kc = H('conf'||K1||K2||K3||tr)\n"
         "  tagG = MAC(kc, 'tagGW'||tr);   zeroize e_G, e_G^",
         C_GREENL, C_TEAL)

    ax.annotate("", xy=(2.40, 2.62), xytext=(8.60, 2.62),
                arrowprops=dict(arrowstyle="-|>", color=C_TEAL, lw=1.7))
    ax.text(5.50, 2.72, "M2 = < [W_G], E_G, tagG, TS_G >   (69 B cached / 102 B online)",
            ha="center", va="bottom", fontsize=7.9, fontweight="bold", color=C_TEAL)

    note(0.15, 1.08, 5.15, 1.32,
         "3. Device D: Verify tagG, accept SK & zeroize RAM\n"
         "  Check TS_G & E_G in G\\{O}; load/recon PK_G\n"
         "  K1 = e_D^ * E_G,  K2 = sk_D * E_G,  K3 = e_D^ * PK_G\n"
         "  Derive SK, kc; constant-time check tagG == MAC(kc, 'tagGW'||tr)\n"
         "  tagD = MAC(kc, 'tagDev'||tr);  zeroize R_D, x_D, t_D, sk_D, e_D, kc",
         C_LIGHT, C_BLUE)

    ax.annotate("", xy=(8.60, 0.72), xytext=(2.40, 0.72),
                arrowprops=dict(arrowstyle="-|>", color=C_BLUE, lw=1.7))
    ax.text(5.50, 0.80, "M3 = < tagD >   (32 B)",
            ha="center", va="bottom", fontsize=7.9, fontweight="bold", color=C_BLUE)

    note(5.55, 0.06, 5.30, 0.52,
         "4. Gateway G: Constant-time check tagD == MAC(kc, 'tagDev'||tr)\n"
         "  Accept SK and zeroize confirmation key kc",
         C_GREENL, C_TEAL)

    save_fig(fig, "fig2_protocol")

# Fig 3: Computational Overhead (Pinned AMD OpenSSL + Zhang Table 3 Operation-Cost Model Projection)
def make_fig3():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.2))
    ep = B["endpoint_comparisons_us"]

    labels_a = [
        "PCL-AKA\n(P-256, cached+AEAD)",
        "PCL-AKA\n(P-256, online)",
        "Zhang et al.\n(Auth only, Ep.A)",
        "PCL-AKA\n(SM2, cached+AEAD)",
        "PCL-AKA\n(SM2, online+AEAD)",
        "Zhang et al.\n(Auth+SED, Ep.B)",
        "Kong & Tian\n(Initial Auth)"
    ]
    vals_a = [
        ep["pcl_p256_cached_endpoint_b_total"],
        B["handshakes"]["pcl_p256_online"]["total_us"]["median"],
        ep["zhang2026_auth_only_total"],
        ep["pcl_sm2_cached_endpoint_b_total"],
        ep["pcl_sm2_online_endpoint_b_total"],
        ep["zhang2026_auth_plus_sed_total"],
        16 * B["primitives_us"]["sm2_mul_pt"]["median"] + 13 * B["primitives_us"]["sm3"]["median"],
    ]
    colors_a = [C_TEAL, "#66c2a5", C_GRAY, C_BLUE, "#5b8cc4", C_RED, C_ORANGE]
    y_pos = np.arange(len(labels_a))
    bars = ax1.barh(y_pos, vals_a, color=colors_a, height=0.60, edgecolor="#333333", linewidth=0.5)
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(labels_a, fontsize=7.8)
    ax1.invert_yaxis()
    ax1.set_xlabel("Total Compute Latency (us, Pinned CPU 0)")
    ax1.set_title("(a) Measured / Unified-Priced (OpenSSL 3.0.13)")
    ax1.set_xlim(0, max(vals_a) * 1.24)
    ax1.grid(axis="x", linestyle=":", alpha=0.5)
    for b, v in zip(bars, vals_a):
        ax1.text(v + 60, b.get_y() + b.get_height()/2, f"{v:.1f}", va="center", ha="left", fontsize=7.9)

    p = B["projected_zhang2026_table3_ms"]
    labels_b = [
        "Zhang\n(Auth)",
        "PCL-AKA\n(cached)",
        "PCL-AKA\n(online)",
        "Jia/Xiang\n(2-way)",
        "Zhang\n(Auth+SED)",
        "Kong\n(Initial)"
    ]
    dev_b = [30.2111, 40.1704, 50.2963, 52.1093, 60.3389, 8 * p["model_T_smec_ms"]]
    gw_b  = [30.2111, 40.1704, 50.2963, 52.1093, p["zhang2026_auth_plus_sed_total_ms"] - 60.3389, 8 * p["model_T_smec_ms"]]
    x = np.arange(len(labels_b))
    w = 0.54
    ax2.bar(x, dev_b, width=w, label="Device Side", color=C_BLUE, edgecolor="#333333", lw=0.5)
    ax2.bar(x, gw_b, width=w, bottom=dev_b, label="Gateway Side", color="#9ecae1", edgecolor="#333333", lw=0.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels_b, fontsize=7.9)
    ax2.set_ylabel("Projected Time (ms)")
    ax2.set_title("(b) Projection via Zhang et al. Table 3 Operation Costs")
    ax2.set_ylim(0, 185)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(frameon=False, loc="upper left")
    for xi, (d0, g0) in enumerate(zip(dev_b, gw_b)):
        tot = d0 + g0
        ax2.text(xi, tot + 3.2, f"{tot:.1f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    fig.tight_layout(w_pad=2.2)
    save_fig(fig, "fig3_comp")

# Fig 4: Communication Overhead with Endpoint A/B & Equal-Cache Comparison
def make_fig4():
    fig, ax = plt.subplots(figsize=(9.8, 3.9))
    schemes = [
        "Zhang\n(Auth, cached)\n2 msgs",
        "PCL-AKA\n(Ep.A, cached)\n3 msgs",
        "Zhang\n(Auth, orig.)\n2 msgs",
        "PCL-AKA+AEAD\n(Ep.B, cached)\n3+1 msgs",
        "Zhang+SED\n(Ep.B, cached)\n3 msgs",
        "PCL-AKA+AEAD\n(Ep.B, online)\n3+1 msgs",
        "Zhang+SED\n(Ep.B, orig.)\n3 msgs",
        "Zhang+SED\n(512b SM2)\n3 msgs"
    ]
    bits = [960, 1360, 1488, 1584, 1928, 2112, 2456, 3032]
    cols = ["#95a5a6", C_BLUE, C_GRAY, C_TEAL, "#e67e22", "#5b8cc4", C_RED, "#922b21"]
    x = np.arange(len(schemes))
    bars = ax.bar(x, bits, width=0.56, color=cols, edgecolor="#333333", lw=0.5)
    ax.set_xticks(x)
    ax.set_xticklabels(schemes, fontsize=7.4)
    ax.set_ylabel("Wire Overhead Excl. Common Payload (bits)")
    ax.set_title("Communication Comparison Across Endpoints A (Key Setup) & B (First Protected Data) and Caching Modes")
    ax.set_ylim(0, 3550)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    for b, v in zip(bars, bits):
        ax.text(b.get_x() + b.get_width()/2, v + 55, f"{v}\n({v//8} B)", ha="center", va="bottom", fontsize=7.4)

    save_fig(fig, "fig4_comm")

# Fig 5: Estimated serial gateway compute demand.
def make_fig5():
    fig, ax = plt.subplots(figsize=(7.8, 3.8))
    N = np.array([100, 250, 500, 750, 1000, 1500, 2000])
    ep = B["endpoint_comparisons_us"]

    gw_p256_c  = N * (B["handshakes"]["pcl_p256_cached"]["gateway_us"]["median"] / 1000.0)
    gw_p256_o  = N * (B["handshakes"]["pcl_p256_online"]["gateway_us"]["median"] / 1000.0)
    gw_sm2_c   = N * (B["handshakes"]["pcl_sm2_cached"]["gateway_us"]["median"] / 1000.0)
    gw_sm2_o   = N * (B["handshakes"]["pcl_sm2_online"]["gateway_us"]["median"] / 1000.0)
    gw_zh_auth = N * (ep["zhang2026_auth_only_side"] / 1000.0)
    gw_zh_sed  = N * (ep["zhang2026_auth_plus_sed_gw"] / 1000.0)

    ax.plot(N, gw_zh_sed,  marker="s", ms=5, lw=1.8, color=C_RED,   label="Zhang et al. 2026 (Auth + 1st SED, SM2)")
    ax.plot(N, gw_sm2_o,   marker="^", ms=5, lw=1.6, ls="--", color="#5b8cc4", label="PCL-AKA (SM2, P-online)")
    ax.plot(N, gw_sm2_c,   marker="o", ms=5, lw=2.0, color=C_BLUE,  label="PCL-AKA (SM2, P-cached)")
    ax.plot(N, gw_zh_auth, marker="d", ms=5, lw=1.5, ls=":", color=C_GRAY, label="Zhang et al. 2026 (Auth only, SM2)")
    ax.plot(N, gw_p256_o,  marker="v", ms=4.5, lw=1.5, ls="--", color="#66c2a5", label="PCL-AKA (P-256, P-online)")
    ax.plot(N, gw_p256_c,  marker="o", ms=4.5, lw=1.8, color=C_TEAL, label="PCL-AKA (P-256, P-cached)")

    ax.set_xlabel("Number of Device Handshakes (N)")
    ax.set_ylabel("Estimated Serial Gateway Compute Time (ms)")
    ax.set_title("Estimated Serial Gateway Compute Demand (Single-Core Pinned Median Extrapolation)")
    ax.set_xlim(50, 2280)
    ax.set_ylim(0, gw_zh_sed[-1] * 1.12)
    ax.grid(True, linestyle=":", alpha=0.5)
    ax.legend(frameon=True, facecolor="white", framealpha=0.92, loc="upper left", fontsize=7.6)

    ax.text(2035, gw_zh_sed[-1],  f"{gw_zh_sed[-1]:.0f} ms", va="center", ha="left", fontsize=7.5, color=C_RED, fontweight="bold")
    ax.text(2035, gw_sm2_o[-1],   f"{gw_sm2_o[-1]:.0f} ms",  va="center", ha="left", fontsize=7.3, color="#5b8cc4")
    ax.text(2035, gw_sm2_c[-1],   f"{gw_sm2_c[-1]:.0f} ms",  va="center", ha="left", fontsize=7.5, color=C_BLUE, fontweight="bold")
    ax.text(2035, gw_zh_auth[-1], f"{gw_zh_auth[-1]:.0f} ms", va="center", ha="left", fontsize=7.3, color=C_GRAY)
    ax.text(2035, gw_p256_c[-1],  f"{gw_p256_c[-1]:.0f} ms", va="center", ha="left", fontsize=7.5, color=C_TEAL, fontweight="bold")

    save_fig(fig, "fig5_scale")

if __name__ == "__main__":
    args = parse_args()
    with args.input.open(encoding="utf-8") as stream:
        B = json.load(stream)
    OUT_DIR = args.outdir
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    make_fig1()
    make_fig2()
    make_fig3()
    make_fig4()
    make_fig5()
    print("Generated all five manuscript figures.")
