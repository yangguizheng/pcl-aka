# PCL-AKA

[![Zenodo DOI placeholder](https://zenodo.org/badge/DOI/10.5281/zenodo.XXXXXXXX.svg)](https://doi.org/10.5281/zenodo.XXXXXXXX)

Reproducibility materials for **PCL-AKA: A PUF-Anchored, Escrow-Free Certificateless Authenticated Key Agreement Scheme with Machine-Checked Security for IoT**.

**Authors:** Dongyu Lu, Guizheng Yang, Kejiu Tan, Chengdong Luo, Caixia Wang, and Jingsong Zhou.  
**Affiliation:** Center for Modern Educational Technology, Hechi University, Yizhou, Guangxi 546300, China.  
**Corresponding author:** Guizheng Yang, ygz@hcnu.edu.cn.  
**Target journal:** *Journal of Information Security and Applications* (Elsevier).  
**Software version:** 1.0.0.

The package contains symbolic models, archived proof output, a C/OpenSSL reference benchmark, recorded measurements, and manuscript figure generation. PCL-AKA combines PUF-derived device secrets with certificateless enrollment, a three-message NAXOS-style key exchange, and explicit key confirmation.

The DOI above is a placeholder, not a registered identifier. Replace it with the assigned Zenodo DOI before publication and add that DOI to `CITATION.cff`.

## Repository structure

| Path | Contents |
| --- | --- |
| `models/l1_baseline.spthy` | Baseline model testing peer agreement and payload forward secrecy |
| `models/l1_fixed.spthy` | PCL-AKA model with 16 lemmas |
| `results/l1_baseline_proof_20261202.txt` | Archived baseline proof output and attack traces |
| `results/l1_full_proof_20261202_v2.txt` | Archived PCL-AKA proof output |
| `impl/pcl_aka_bench.c` | C reference implementation, benchmark, and negative tests |
| `impl/pcl_aka_bench_result_v2.json` | Archived manuscript measurements |
| `scripts/make_figures.py` | Five manuscript figures, each exported as PDF and PNG |
| `figs/` | Generated figures; excluded from version control |
| `results/reproduced/` | New benchmark and proof output; excluded from version control |
| `CITATION.cff`, `.zenodo.json` | Citation and deposition metadata |
| `Makefile`, `requirements.txt` | Reproduction targets and Python dependencies |
| `LICENSE` | MIT License |

Run the commands below from the repository root. New experiments use `results/reproduced/` to preserve the manuscript artifacts.

## Formal verification

Use **Tamarin 1.12.0** and **Maude 3.5.1**, both available on `PATH`:

```sh
tamarin-prover --version
maude --version
mkdir -p results/reproduced
tamarin-prover models/l1_baseline.spthy --prove > results/reproduced/l1_baseline_proof.txt 2>&1
tamarin-prover models/l1_fixed.spthy --prove > results/reproduced/l1_full_proof.txt 2>&1
```

Alternatively, run `make verify-tamarin`. The expected summaries are:

| Model | Expected result |
| --- | --- |
| Baseline | `baseline_exec` verified; `baseline_peer_agreement` and `baseline_data_fs` falsified with attack traces |
| PCL-AKA | 16/16 lemmas verified; 0 warnings |

Both archived logs report successful wellformedness checks. Archived processing times are 0.21 s for the baseline and 58.37 s for PCL-AKA; rerun times depend on the environment. The logs retain the original prover build revision and timestamps for provenance.

The PCL-AKA model assumes honest enrollment and fixed, trusted public-key bindings. It includes seven compromise interfaces and explicitly conditions each security lemma on allowed reveals. Type-I public-key replacement and malicious KGC issuance are outside this symbolic model. Two of the 16 lemmas are existential witnesses for executability and impersonation after PUF/NVM compromise; they are not additional universal security claims.

## C/OpenSSL benchmark

The archived run used **OpenSSL 3.0.13** on an **AMD Ryzen Threadripper PRO 7945WX 12-Cores**, with CPU 0 affinity. Install a C compiler, OpenSSL development headers/libraries, and Linux `taskset` (util-linux). Build and run:

```sh
gcc -O2 -Wall -Wextra -o pcl_aka_bench impl/pcl_aka_bench.c -lcrypto -lm
mkdir -p results/reproduced
taskset -c 0 env OMP_NUM_THREADS=1 ./pcl_aka_bench > results/reproduced/pcl_aka_bench_result.json
python3 -m json.tool results/reproduced/pcl_aka_bench_result.json > /dev/null
```

The equivalent targets are `make build` and `make bench`. CPU 0 must be available in the process affinity mask. On systems without `taskset`, `make bench BENCH_RUN='env OMP_NUM_THREADS=1'` runs without affinity; those timings are not directly comparable to the pinned run. For OpenSSL in a nonstandard installation, supply `CPPFLAGS` and `LDFLAGS` to `make`. Strict C99/C11 builds on POSIX systems can use `make build CFLAGS='-O2 -Wall -Wextra -std=c11' CPPFLAGS='-D_POSIX_C_SOURCE=200809L'` (substitute `c99` as needed).

Each primitive uses 5,000 trials; each of four handshake configurations uses 2,000 trials. The archived total handshake medians are:

| Configuration | Median total (microseconds) | Successful handshakes | Negative tests passed |
| --- | ---: | ---: | ---: |
| P-256, cached public keys | 256.367 | 2000/2000 | 5/5 |
| P-256, online reconstruction | 328.145 | 2000/2000 | 6/6 |
| SM2, cached public keys | 1800.506 | 2000/2000 | 5/5 |
| SM2, online reconstruction | 2263.855 | 2000/2000 | 6/6 |

All four archived enrollment checks pass. Negative tests cover an altered gateway identity, stale timestamp, invalid curve point, and corrupted confirmation tags; online mode also tests a corrupted device public-key component. Check these counters in every rerun: the executable reports them in JSON and does not turn a failed counter into a nonzero process exit code. Randomness, hardware, compiler, and OpenSSL build affect new measurements.

**PUF and fuzzy-extractor scope.** `FE.Gen` and `FE.Rep` execute in software using a code-offset construction with threefold repetition and hashing. PUF responses are randomly generated software inputs. The BER study injects independent bit flips at BER 0, 0.005, 0.01, and 0.02, with 2,000 trials per setting; archived failure rates are 0, 0.01850, 0.07350, and 0.27700. Handshake trials use a separate bounded-noise routine. These experiments do not measure a physical SRAM PUF or establish hardware reliability.

**AEAD scope.** When `SM4-GCM` is unavailable, the benchmark uses **AES-128-GCM**. The archived OpenSSL 3.0.13 run records `"sm4_aead_cipher": "AES-128-GCM (fallback)"`. Accordingly, the retained JSON keys `sm4_gcm_128B_enc` and `sm4_gcm_128B_dec` contain AES fallback timings in this dataset. They must not be interpreted as native SM4-GCM measurements. Endpoint B adds encryption and decryption of a 128-byte first protected payload to the handshake timing.

Comparisons with other protocols use operation counts priced with measured primitives or the stated literature cost model. They are distinct from measured PCL-AKA handshakes. The gateway scaling figure extrapolates serial median compute time; it is not a concurrent network-load experiment.

## Figure regeneration

```sh
python3 -m pip install -r requirements.txt
python3 scripts/make_figures.py
```

This writes `fig1_arch`, `fig2_protocol`, `fig3_comp`, `fig4_comm`, and `fig5_scale` as PDF and PNG in `figs/`. Defaults resolve relative to the script's repository, so they also work when launched from another working directory. Explicit relative arguments resolve against the caller's working directory:

```sh
python3 scripts/make_figures.py --input results/reproduced/pcl_aka_bench_result.json --outdir figs/reproduced
```

Figures retain the manuscript's protocol annotations, communication counts, and literature-model constants. Benchmark-dependent panels read the selected JSON. Install the Python dependencies before using `make figures`.

## Checks and generated outputs

`make check` validates both metadata files and the archived benchmark JSON, compiles the figure script to bytecode, and checks C syntax with warnings enabled. It requires OpenSSL headers but does not rerun the benchmark or theorem prover. `make verify-tamarin` and `make bench` perform those experiments separately. `make clean` is intentionally non-destructive: it reports generated-output locations and retains all files.

## License and citation

The software and accompanying release materials are distributed under the [MIT License](LICENSE). GitHub citation metadata is provided in [CITATION.cff](CITATION.cff). Cite the software release using the assigned DOI; the entry below deliberately retains the DOI placeholder until registration:

```bibtex
@software{lu2026pclaka,
  author = {Lu, Dongyu and Yang, Guizheng and Tan, Kejiu and Luo, Chengdong and Wang, Caixia and Zhou, Jingsong},
  title = {{PCL-AKA}: A {PUF}-Anchored, Escrow-Free Certificateless Authenticated Key Agreement Scheme with Machine-Checked Security for {IoT}},
  year = {2026},
  version = {1.0.0},
  publisher = {Zenodo},
  doi = {10.5281/zenodo.XXXXXXXX},
  url = {https://doi.org/10.5281/zenodo.XXXXXXXX}
}
```
