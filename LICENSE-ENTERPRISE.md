# Mukoz Enterprise License (`LicenseRef-CAPHTECH-Enterprise`)

Copyright (c) 2026 CAPH TECH Inc. All rights reserved.

Required Notice: Copyright (c) 2026 CAPH TECH Inc. (https://github.com/CAPHTECH/mukoz)

---

## Scope of This License

This license governs **only** the Mukoz Enterprise components located under:

- `enterprise/` (in the root `mukoz` crate, enabled via `--features enterprise`)
- `emu-icicle/enterprise/` (in the `mukoz-emu-icicle` crate, enabled via `--features enterprise`)

All other files in this repository outside `enterprise/`, `emu-icicle/enterprise/`, and `emu/`
remain Open Source Software under **`MIT OR Apache-2.0`** ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)). The optional Unicorn emulator process under `emu/` remains
licensed separately under **`GPL-2.0-or-later`** ([emu/LICENSE](emu/LICENSE)) and is never linked
into `mukoz` or `mukoz-emu-icicle`.

The files under `emu-icicle/enterprise/sleigh/` are modified derivative works of the
Ghidra AArch64 and x86 processor specifications originally licensed under the **Apache License,
Version 2.0** ([emu-icicle/sleigh/LICENSE](emu-icicle/sleigh/LICENSE),
[emu-icicle/sleigh/NOTICE](emu-icicle/sleigh/NOTICE)), distributed with modifications by
CAPH TECH Inc. pursuant to Section 4 of the Apache License 2.0. This license covers only the
modifications made by CAPH TECH Inc.; the unmodified upstream portions of those files remain under
the Apache License 2.0, and nothing in this license limits your rights to them.

---

## Multi-Licensing Choice

CAPH TECH Inc. ("The Licensor") offers the Mukoz Enterprise components ("The Software") under your
choice of **any one** of the following four license grants, provided you meet all conditions and
eligibility criteria of the grant you select:

### Option A — Noncommercial, Academic & Personal Use (`PolyForm-Noncommercial-1.0.0`)

For personal projects, academic research, educational institutions, non-profit organizations, and
other noncommercial purposes, you may use, modify, and distribute The Software under the exact,
unmodified terms of the **PolyForm Noncommercial License 1.0.0**. As that license states, use by any
charitable organization, educational institution, public research organization, public safety or
health organization, environmental protection organization, or government institution is a
permitted purpose regardless of its size or source of funding; CAPH TECH Inc. intends this, and the
thresholds of Options C and D do not apply to such use:

- **SPDX Identifier:** `PolyForm-Noncommercial-1.0.0`
- **Canonical License Text URL:** <https://polyformproject.org/licenses/noncommercial/1.0.0>
- **SPDX Reference URL:** <https://spdx.org/licenses/PolyForm-Noncommercial-1.0.0.html>

### Option B — Enterprise PoC & Evaluation Free Trial (`LicenseRef-PolyForm-Free-Trial-1.0.0`)

Any organization of **any size** (including mid-market and large enterprises) may evaluate whether
The Software suits a particular application for **less than 32 consecutive calendar days** under
the exact, unmodified terms of the **PolyForm Free Trial License 1.0.0**:

- **Identifier:** `LicenseRef-PolyForm-Free-Trial-1.0.0`
- **Canonical License Text URL:** <https://polyformproject.org/licenses/free-trial/1.0.0>

*(Production deployment, CI/CD gating of shipping artifacts, redistribution, or evaluation beyond
31 consecutive calendar days requires Option C, if eligible, or Option D.)*

### Option C — CAPH TECH Small-Business Production Grant (Free Production Use)

Subject to the terms below, CAPH TECH Inc. grants you a royalty-free, non-exclusive,
non-transferable, worldwide copyright and patent license to use and modify The Software internally
(including in production CI/CD pipelines) for the benefit of **Your Company**, **strictly provided**
that Your Company satisfies **both** of the following thresholds:

1. **Headcount Threshold:** Fewer than **50 total individuals** working as employees (full-time or
   part-time), officers, and independent contractors across Your Company; **AND**
2. **Revenue Threshold:** Less than **¥500,000,000 JPY** (5億円) **and** less than
   **$5,000,000 USD** in total consolidated gross revenue in the prior fiscal/tax year.

#### Conditions of Option C:
1. **No Commercial Redistribution / Managed SaaS:** Option C permits internal use and internal
   modifications by Your Company (and verifying binaries that Your Company distributes), but does
   **not** permit redistributing Mukoz Enterprise itself as a standalone product, OEM bundle, or
   hosted verification SaaS/API to third parties.
2. **Corporate Group Aggregation ("Your Company"):** Consistent with the PolyForm Project
   definition, **Your Company** means any legal entity, sole proprietorship, or organization that
   you work for or represent, **plus** all parent, subsidiary, and sister organizations that have
   control over, are under the control of, or are under common control with that organization
   (where "control" means ownership of >50% of voting equity/assets or the power to direct
   management and policies by vote, contract, or otherwise, directly or indirectly). Note that if
   Your Company uses The Software to perform contracted verification services on behalf of a client
   entity that exceeds the thresholds above, the client entity's thresholds apply to that engagement.
3. **Notices:** Any internal copies or permitted modifications must retain `Required Notice:` lines
   and a copy of (or link to) this file.
4. **Patent Defense:** If you or Your Company make any written claim that Mukoz or The Software
   infringes or contributes to infringement of any patent, all patent licenses granted hereunder
   terminate immediately.
5. **Cure Period for Good-Faith Threshold Growth:** The first time you are notified in writing
   that Your Company has exceeded the thresholds—or within **32 consecutive
   calendar days** after Your Company closes a fiscal year or transaction exceeding the thresholds—
   your license continues during that 32-day window while you either transition to a Commercial
   Enterprise License (Option D) or cease use of the `enterprise` feature (reverting to the
   `MIT OR Apache-2.0` Community edition). Otherwise, all licenses under Option C end immediately.
6. **No Warranty / No Liability:** As far as the law allows, The Software comes **"AS IS"**,
   without any warranty or condition, and CAPH TECH Inc. will not be liable to you or Your Company
   for any damages arising out of these terms or the use or nature of The Software, under any kind
   of legal claim.
7. **Violations:** The first time you are notified in writing that you have violated any term of
   Option C other than the thresholds (which condition 5 covers), or done anything with The
   Software not covered by your license, your license can nonetheless continue if you come into
   full compliance with these terms, and take practical steps to correct past violations, within
   32 days of receiving notice. Otherwise, all your licenses under Option C end immediately.

### Option D — CAPH TECH Commercial Enterprise License (Mid & Large Enterprises / OEM)

Unless your use qualifies under Option A, a paid **Mukoz Enterprise Commercial Agreement** from
CAPH TECH Inc. is required if **any** of the following apply:

- Your Company has **50 or more total individuals** (employees + contractors); **OR**
- Your Company had **¥500,000,000 JPY ($5,000,000 USD) or more** in consolidated annual gross
  revenue in the prior fiscal year; **OR**
- You use The Software past the 32-day Free Trial window without qualifying under Option A or C; **OR**
- You embed, redistribute, or offer Mukoz Enterprise to third parties as part of a commercial
  product, toolchain, SDK, or hosted service.

Commercial Enterprise subscriptions include production license rights, SLA support, signed audit
evidence bundles, and optional target/ISA qualification packs.

- **Licensing Contact and Notices:** Send licensing and commercial inquiries, and any written
  notice to CAPH TECH Inc. under these terms, to <mailto:info@caph.tech>.

---

## Summary Table (日本語要約 / Reference Only)

> ※法的効力は上記の英語正文が優先します。

| 利用形態・組織規模 | 適用ライセンス | 費用 |
|---|---|---|
| **Mukoz Community Core**（デフォルトビルド: `enterprise` 機能なし） | `MIT OR Apache-2.0` | **無料（規模不問・商用可）** |
| **個人・学術研究・非営利団体・教育機関・公的研究機関・政府機関の利用**（規模・資金源を問わない。`--features enterprise` 含む） | `PolyForm-Noncommercial-1.0.0` (Option A) | **無料** |
| **中・大企業の PoC / 導入評価**（連続 32 日未満） | `LicenseRef-PolyForm-Free-Trial-1.0.0` (Option B) | **無料（契約手続不要）** |
| **小規模企業の本番利用**（従業員・業務委託 50 名未満 **かつ** 連結年商 5 億円 / $5M 未満） | CAPH TECH Small-Business Grant (Option C) | **無料** |
| **中・大企業の本番利用**（50 名以上 **または** 年商 5 億円 / $5M 以上）・OEM 再配布 | CAPH TECH Commercial Enterprise License (Option D) | **有償（年間サブスクリプション）** |
