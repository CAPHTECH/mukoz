# Mukoz マネタイズ設計・ライセンス戦略書

最終更新: 2026-12-15  
著作権者・提供元: **CAPH TECH Inc.**

本書は、機械語バイナリ契約検証基盤 **Mukoz** の事業化（マネタイズ）モデル、PolyForm 系ライセンスを用いた法務設計、およびリポジトリ内の Open Core 物理分離アーキテクチャを定義する。

---

## 1. エグゼクティブ・サマリ（結論）

Mukoz は **Open Core + PolyForm マルチライセンス方式** を採用する。

1. **コア基盤（Mukoz Community）は `MIT OR Apache-2.0` を維持**:
   - `mukoz` 基本 CLI、`mukoz.contract/1` 契約仕様、基本 x86-64 / AArch64 整数検証・ABI 検証・メモリ境界監視に加え、ELF 再配置可能オブジェクト（`.o` の `object_symbol`＋`.rodata*` 再配置）検査および基本 `mukoz compare`（出力等価性 `equivalence.outputs`・動的命令数比 `--max-insn-ratio`）を完全な OSI オープンソースのまま公開する。
   - これにより、大企業の現場エンジニアでも法務稟議ゼロで手元導入でき、機械語空間で超最適化したアルゴリズムを安全な高級言語ソース（`#![forbid(unsafe_code)]` Rust / C / C++）へ還元・等価検証する開発ループと `mukoz.contract/1` 規格をデファクトとして普及させる。
2. **高度検証・コンパイラ還元 CI 監査パック（Mukoz Enterprise: `--features enterprise`）を中・大企業向けに有償化**:
   - AArch64 および x86-64 サーバー向け高度 SIMD/暗号/FP16 SLEIGH 命令拡張（AArch64 `SDOT`/`CRC32`/`PMULL` 等、x86-64 `PSHUFB`/`PSADBW`/飽和演算 `PADDUSB`・`PSUBUSB`・`PADDSB`・`PSUBSB`/`PABSB`/`PTEST` 等）、バイト長厳密・比較コードカバレッジ＆コンパイラ生成フォールバック/未実行パス CI ゲート監査（`mukoz compare --min-cand-coverage` / `audit.candidate_coverage` / `CANDIDATE_UNEXERCISED_CODE_PATH`）、`fold` 逐次契約・AArch64 NaN 規定準拠 IEEE-754 浮動小数点契約ビルトインを `enterprise/` および `emu-icicle/enterprise/` に物理分離する。
3. **PolyForm 系ライセンス＋小規模企業特則による明確な線引き**:
   - **個人・学術・非営利・教育機関・公的研究機関・政府機関**（規模・資金源を問わない）: `PolyForm-Noncommercial-1.0.0` で**無料**（PolyForm Noncommercial の「Noncommercial Organizations」条項による。意図した設計）
   - **中・大企業の PoC 評価（32 日未満）**: `LicenseRef-PolyForm-Free-Trial-1.0.0` で**契約不要・無料**
   - **小規模企業（50 名未満 かつ 年商 5 億円 / $5M 未満）**: Small-Business Grant で**本番無料**
   - **中・大企業（50 名以上 または 年商 5 億円 / $5M 以上）の本番・CI 運用**: **有償サブスクリプション**

---

## 2. PolyForm 系ライセンス採用の評価と法務上の重要ポイント

### 2.1 なぜ PolyForm 系が Mukoz に最適か

| 比較軸 | PolyForm 系（採用） | BSL 1.1 / FSL | AGPL-3.0 | 独自プロプライエタリ条文のみ |
|---|---|---|---|---|
| **条文の明快さ・法務認知** | 米国 OSS 専門弁護士（Heather Meeker 氏ら）起草、約 400 語の平易な英語、Noncommercial と Small Business は SPDX 登録済（Free Trial は未登録のため `LicenseRef-PolyForm-Free-Trial-1.0.0` と表記） | 認知度は高いが変更日（Change Date）条項が必須 | 認知度は高いが社内 CI 利用に効かない | 顧客法務の全文リーガルチェックで PoC が数ヶ月止まる |
| **将来の強制 OSS 化リスク** | **なし**（永続的に Enterprise 優位性を維持可能） | **あり**（最大 4 年等で自動的に Apache-2.0 等へ転換される） | 初日から OSS | なし |
| **大企業 CI 利用への強制力** | **強い**（「使用（Use）」自体に条件がかかるため社内 CI でも有償化が効く） | 強い | **弱い**（ネットワーク提供・再配布しない社内 CI 利用では素通りされる） | 強い |
| **PoC 導入摩擦** | `LicenseRef-PolyForm-Free-Trial-1.0.0` 併用で **32 日間稟議ゼロ評価**が可能 | 評価条項を別途書く必要あり | 社内ポリシーで全面禁止の大企業が多い | NDA・評価契約が毎回必要 |

### 2.2 PolyForm を実運用する際の「3 つの落とし穴」と今回の解決策

PolyForm 系ライセンスには実務上必ず押さえるべきルールが 3 点あり、[LICENSE-ENTERPRISE.md](LICENSE-ENTERPRISE.md) ではすべて解消している：

1. **条文改変禁止ルール（しきい値固定問題）**:
   - 公式の `PolyForm-Small-Business-1.0.0` は条文内に **「従業員・業務委託 100 名未満 かつ 年商 $1,000,000 USD（2019 年基準 CPI 調整）未満」** がハードコードされている。PolyForm Project の規約上、数字を `50 名` や `5 億円` に書き換えた文書に「PolyForm Small Business」の名称を使うことはできない。
   - **解決策**:
     - 非商用枠には無改変の公式 **`PolyForm-Noncommercial-1.0.0`**、PoC 評価枠には無改変の公式 **`LicenseRef-PolyForm-Free-Trial-1.0.0`** をそのまま適用。
     - 小規模企業枠（**50 名未満 かつ 連結年商 5 億円 / $5M 未満**）および親子・グループ会社合算規定（PolyForm の `Your company` 定義準拠）は、CAPH TECH による追加許諾（**Option C: CAPH TECH Small-Business Production Grant**）として [LICENSE-ENTERPRISE.md](LICENSE-ENTERPRISE.md) に明記した。
     - *(補足: 将来もし「100 名未満まで無料でも SPDX 標準 ID 一本にしたい」場合は、Option C を無改変 `PolyForm-Small-Business-1.0.0` ＋「年商上限を $1M から 5 億円/$5M へ引き上げる Additional Grant Rider」に 1 段落で切り替え可能。)*
2. **個人・大学研究室の扱い**:
   - `PolyForm-Small-Business-1.0.0` 単体では「会社（your company）の利益のための利用」のみが定義されており、法人を持たない個人開発者や大学研究室の解釈が曖昧になる議論がある。
   - **解決策**: **`PolyForm-Noncommercial-1.0.0`** を Option A として並列付与することで、個人・学術・OSS 研究利用を完全に保護した。
3. **子会社・SIer 経由のバイパス防止**:
   - 大企業が 30 名規模の子会社や外部委託先を使って無償枠を適用する抜け穴を防ぐため、PolyForm 標準の支配基準（議決権・資産の過半数または経営支配による親子・兄弟会社の連結判定）に加え、**「しきい値超過クライアント向けの受託検証業務にはクライアント側の規模基準を適用する」** 条項を明記した。

---

## 3. エディション別・機能境界設計（Community vs. Enterprise）

```mermaid
flowchart TB
    subgraph Core["Mukoz Community Core (MIT OR Apache-2.0)"]
        CLI["mukoz CLI / JSON API (mukoz/1)\n(check, inspect --disasm, compare --max-insn-ratio)"]
        Spec["mukoz.contract/1・binding/1・suite/1 基本仕様\n(bv8..64, bytes, forall, count, join, u16/32/64le)"]
        BaseEmu["mukoz-emu-icicle 基本エンジン & ELF .o 再配置ローダ\n(x86-64 / AArch64 基本命令・LDRSB/LDRSH 修正・d8-d15 ABI 検査)"]
        Host["Linux / macOS arm64 ホスト実行・隔離・Engine Qualification"]
    end

    subgraph Ent["Mukoz Enterprise (--features enterprise / LICENSE-ENTERPRISE.md)"]
        Sleigh["高度 ISA / AI 推論・サーバー SIMD SLEIGH パック\n(AArch64: SDOT, ベクトル SCVTF, CRC32, PMULL, NEON 還元/比較/置換\nx86-64: PSHUFB, PSADBW, PADDUSB/PSUBUSB, PADDSB/PSUBSB, PABSB, PTEST 等)"]
        ExprExt["高度契約 DSL 拡張\n(逐次 fold 式・AArch64 NaN 準拠 IEEE-754 f16_to_f32 / f32_to_f16 / i32_to_f32 / f32_add / f32_mul / f32_close)"]
        Audit["比較カバレッジ・未実行フォールバック CI 監査\n(check/compare 命令長厳密バイトカバレッジ・mukoz compare --min-cand-coverage\naudit.candidate_coverage ゲート・UNEXERCISED_CODE_PATH 警告)"]
    end

    subgraph OptionalGPL["別プロセス・オプション (GPL-2.0-or-later)"]
        Unicorn["mukoz-emu (Unicorn)\n※ mukoz-emu/1 標準入出力プロトコル分離・MUKOZ_EMU 指定時のみ使用・リンクなし"]
    end

    Core --> Ent
    Core -. "MUKOZ_EMU 指定時のみ (非リンク)" .-> Unicorn
```

### 境界設計の原則

- **健全性（Soundness）に関わるバグ修正は Community Core に残す**:
  - 例: AArch64 `d8..d15` callee-saved レジスタ破壊検出、Ghidra 上流の `LDRSB`/`LDRSH` 32-bit 符号拡張バグ修正、上流で XOR ではなく OR を計算していた `EOR3` の修正、macOS `arm64` 対応は Community でも正しく動作させる（「無料版だと誤って `ACCEPT` してしまう」状態は絶対に作らず、信頼性を担保する）。
- **開発者採用フックは Community に開放し、本番 CI 統制・高度 SIMD 監査を Enterprise に集約する**:
  - 基本の `mukoz compare`（`.bin` と `.o` 間の出力等価性 `equivalence.outputs` および動的命令数比 `--max-insn-ratio`）は Community に残し、コンパイラ還元ワークフローを摩擦ゼロで普及させる。
  - 一方、量子化 LLM・推論カーネル（AArch64 `SDOT` / `FP16`）・暗号/チェックサム（`CRC32` / `PMULL`）・**x86-64 高度サーバー SIMD パック**（`PSHUFB`, `PSADBW`, 飽和演算 `PADDUSB`/`PSUBUSB`/`PADDSB`/`PSUBSB`, `PABSB`, `PTEST` 等: `emu-icicle/enterprise/`）、およびコンパイラが `.o` に暗黙生成したスカラー・フォールバック分岐やデッドパス/バックドア候補を CI で検出・遮断する **比較カバレッジ監査（`mukoz compare --min-cand-coverage` / `CANDIDATE_UNEXERCISED_CODE_PATH`: `enterprise/coverage.rs`）** は Enterprise の中核価値とする。
- **物理ディレクトリ分離（Clean-Room Open Core）**:
  - Enterprise コードは `enterprise/` と `emu-icicle/enterprise/` のみに配置。万一この 2 ディレクトリを削除しても、`cargo build --release`（デフォルト feature）は一切の修正なしで、Enterprise コードを含まない Community 版としてビルド・テスト通過する（Mukoz 自身のコードは `MIT OR Apache-2.0`。組込みの Ghidra SLEIGH 仕様は `Apache-2.0`、その他の第三者コンポーネントは各ライセンスのまま。[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) 参照）。

---

## 4. 価格・パッケージング設計案（プライシング・ティア）

中・大企業のセキュリティ・QA・組込み検証ツール予算（静的解析・ファジング・形式検証ツール帯）に合わせ、**CI リポジトリ/パイプライン単位＋シート数（または年間サイトライセンス）** のハイブリッド年間サブスクリプションとする。

| プラン | 対象 | 主な提供内容 | 参考価格帯（税抜・年額） |
|---|---|---|---|
| **Community** | 全ユーザー（大企業含む） | `MIT OR Apache-2.0` コア機能一式 | **¥0** |
| **Free Trial / Small Business** | 32 日未満の評価（全企業）、または 50 名未満 かつ 年商 5 億円未満の企業 | Mukoz Enterprise 全機能（セルフサポート） | **¥0** |
| **Enterprise Standard** | 従業員 50〜499 名 または 年商 5〜100 億円の中堅・成長企業 | Mukoz Enterprise 本番利用権（最大 5 CI パイプライン / 25 開発者）、メール SLA サポート（翌営業日） | **¥1,800,000 / 年**（月換算 15 万円） |
| **Enterprise Scale** | 従業員 500 名以上 または 年商 100 億円以上の大企業 | 無制限 CI 実行、署名付き監査証跡（SLSA / SBOM 連携）、優先サポート、四半期アップデート保証 | **¥4,800,000〜 / 年**（事業部単位・全社契約は個別見積） |
| **Safety & Custom ISA Pack**（アドオン / 受託連携） | 車載・半導体・防衛産業・金融・AI 推論基盤ベンダー（民間企業。政府機関・公的研究機関そのものは Option A により無償） | SVE2 / AVX-512 / RISC-V Vector / 独自 NPU 命令 SLEIGH 実装、ISO 26262 / IEC 61508 ツール適格性確認（Tool Qualification）支援 | **¥3,000,000〜 / 年** ＋ 初期導入・カスタム契約設計 PoC（¥2,000,000〜） |

### 推奨 Go-To-Market（収益化ステップ）

1. **Step 1（導入フック — 「生バイナリ本番禁止 / `#![forbid(unsafe_code)]`」障壁の突破）**:
   - 大企業の多くは「生バイナリや `unsafe` コードを本番リポジトリに投入できない」という品質・セキュリティ統制を持つ。これに対し Mukoz は、機械語空間で限界性能のアルゴリズムを超最適化したうえで **安全な Rust / C / C++ ソース（ELF `.o`）へ還元**し、生バイナリと `.o` のビット完全等価性を `mukoz compare` で証明するワークフローを提示する。
   - 実証例として、`fsl-lsp` の UTF-8→UTF-16 行列変換ホットパスでは **`#![forbid(unsafe_code)]` を維持したまま safe Rust で 10.9 倍高速化**を達成し、さらに古典的 Mycroft SWAR ゼロバイト判定式に潜んでいた `0x0a`/`0x0b` 隣接時のバイト間桁借りバグを本番混入前に `REJECT`（反例自動生成）で捕捉した。この実証レポートと OSS コア＋`LicenseRef-PolyForm-Free-Trial-1.0.0`（稟議不要 32 日評価）で開発現場へ導入フックを作る。
2. **Step 2（初期キャッシュ化 — クラウド/CPU コスト削減 ROI で売る PoC パック）**:
   - 純粋なセキュリティ保険コスト（守り）だけでなく、**推論基盤・データ処理・開発基盤ホットパスの CPU 時間およびクラウド費用を直接削減する投資対効果（ROI）** を主訴求に据える。大企業向けに「ホットパス超最適化＆safe ソース還元＋契約作成＋Mukoz Enterprise 導入 PoC パック（200〜500 万円）」を提供して初期キャッシュを獲得し、現場 CI に `--gate` を組み込む。
3. **Step 3（ARR 積み上げ — ゼロノイズ性能・カバレッジ CI 回帰ゲートと高度 SIMD パックの定着）**:
   - 共有 CI ランナー上の実行時間ベンチマークはノイズが多くフレーキーになりやすい。対して `mukoz compare --max-insn-ratio ... --min-cand-coverage ... --gate` は、動的命令数比とバイトカバレッジ（コンパイラが暗黙生成した未実行フォールバック分岐やデッドパスの混入防止）をエミュレータ上で決定論的に同時判定するため、**ノイズゼロの性能・カバレッジ CI 回帰ゲート**として機能する。
   - Enterprise の x86-64 / AArch64 高度 SIMD SLEIGH パックとあわせ、このゲートが本番リリース判定に定着した段階（32 日評価完了時）で **Enterprise Standard / Scale 年間契約**へ転換し、継続 ARR を積み上げる。

---

## 5. サードパーティ依存ライセンスと法的整合性チェック

Mukoz Enterprise を商用・有償ライセンスで配布するにあたり、全依存関係のライセンス適合性を確認済みである。

| コンポーネント | ライセンス | Enterprise 有償配布との整合性 | 対応状況 |
|---|---|---|---|
| `mukoz` / `mukoz-kernels` 本体 | CAPH TECH が権利を保有または管理（`emu-icicle/sleigh/` などの第三者由来部分を除く） | 外部 PR は未受入。AI の支援で書かれた部分にどこまで著作権が及ぶかは法務確認中 | 将来の外部寄稿に備え [CLA.md](CLA.md) を整備済 |
| `icicle-vm` / `pcode` | `MIT OR Apache-2.0` | プロプライエタリ・PolyForm 配布完全適合 | 著作権表示維持 |
| Ghidra SLEIGH 定義 (`sleigh/`) | `Apache-2.0` + US Public Domain | **Apache-2.0 第 4 条**により、改変ファイルへの変更履歴明記と `LICENSE`/`NOTICE` 同梱を条件に、派生作品を異なるライセンス（Enterprise ライセンス）で配布可能 | `emu-icicle/enterprise/NOTICE` と各 `.sinc` 冒頭に変更告知を明記済 |
| `capstone` / `capstone-sys`（任意 `disasm`） | Rust バインディングは `MIT`。同梱の Capstone C 本体は `BSD-3-Clause`、その LLVM 由来テーブルは `NCSA` | 適合。ただし `disasm` 有効のバイナリを配布する場合は、MIT に加えて Capstone の `LICENSE.TXT`（BSD-3-Clause）と `LICENSE_LLVM.TXT`（NCSA）の著作権表示・条件文を同梱する必要がある | `--no-default-features` で除外も可能 |
| `mukoz-emu`（Unicorn） | `GPL-2.0-or-later` | **別プログラム・非デフォルトビルド**。`mukoz` とは公開仕様 `mukoz-emu/1` JSON 行プロトコル（標準入出力パイプ）のみで通信し、一切リンクしない | 商用バイナリ配布物には `mukoz-emu` を同梱せず、必要なユーザーが手元でビルドする形態を維持 |
