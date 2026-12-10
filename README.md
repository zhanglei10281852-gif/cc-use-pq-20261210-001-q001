# 分拣固件放行取证

回收分拣线维护人员在上线前可用同一组模拟来料对照参考固件和待验固件。两版都报告同一工位时，仍能检查是否进入同一种扫描状态、实际经过哪个工位决策，以及是否完成工位确认。工具使用 QEMU 运行自建实验控制器，保留实际 ELF、原始指令记录、工况和结论，供另一班复核。

## 运行环境

Linux x86-64，Node.js 22.23.4，npm 10.9.9，QEMU user-mode 7.2.22。构建内置实验样本需要 GCC 与 GNU binutils。应用代码使用 Node.js 标准库。运行、测试和样本构建均可离线。使用自己编译且能安全执行的实验控制器。

```sh
npm run build
npm test
npm run acceptance
```

## 一次放行复核

```sh
node src/cli.mjs assess --suite fixtures/intake.json --reference build/reference.elf --candidate build/rollout.elf --store evidence-store
node src/cli.mjs list --store evidence-store
```

评定输出包含证据 ID。退出码 0 表示通过，3 表示有待验固件被阻止放行，4 表示证据不足，2 表示输入或运行请求错误。三个可查询的结论都会保存原始证据。通过 `show` 可查看完整案卷，通过 `verify` 可离线重建取证结论，通过 `excerpt` 可校验并摘录指定工况和探针附近的原始指令日志，通过 `note` 可生成值班交接记录。 `compare` 仅接受工况、参考固件、QEMU 版本和采集限制一致的两个案卷，并检查逐工况参考行为一致。

```sh
npm start -- --store evidence-store --port 8080
```

读服务绑定本地回环地址。`GET /reports` 返回最近的案卷，可用 `limit` 指定 1–100。`GET /reports/{id}` 返回放行状态及按工况拆分的证据摘要。`GET /reports/{id}/verify` 返回复核结果、构件身份与原始日志的校验信息。案卷不完整或损坏时返回 409。分析使用 CLI，读服务只查询已经保存的案卷。

## 去掉符号的精简发行物与外置探针资料

`npm run build` 在原有三个带符号构件之外，还会从同一次构建生成：

- `build/streamline.elf`（以及同字节的 `build/rollout-stripped.elf`）：由 `build/rollout.elf` 经 `strip` 得到的精简控制器，保留 GNU Build ID 与全部探针地址，不含符号表；
- `build/streamline.probes.json`（等同 `build/rollout.probes.json`）：供应方交付的同次构建探针资料，记录 Build ID、来源 ELF 的 SHA-256 和九个探针的 `name/event/pc/size`；
- `build/reference-stripped.elf` 与 `build/reference-stripped.probes.json`：干净参考构件的精简版及其资料；
- `build/previous.probes.json`：上一版（`reference` 构建）的探针资料，用于演示误拿旧资料。

精简候选的评定显式携带资料路径：

```sh
node src/cli.mjs assess --suite fixtures/intake.json \
  --reference build/reference.elf \
  --candidate build/streamline.elf \
  --candidate-probes build/streamline.probes.json \
  --store evidence-store
```

`--candidate-probes`（也接受 `--candidate-probe-map`、`--candidate-materials`、`--probe-map`、`--probes` 等别名）与可选的 `--reference-probes` 指向探针资料 JSON。资料也接受 `inspect --elf build/rollout.elf` 输出的构件描述形状。不带资料时，带符号 ELF 仍从自身符号表归属；精简 ELF 没有符号表，只能保留标准输出工位与原始指令记录。

身份核对只认真实关联：资料的 GNU Build ID 必须与**实际运行并归档的那份 ELF** 一致（`strip` 不改变 Build ID），或资料中的 ELF SHA-256 与运行文件一致；同时每个探针地址必须落在该 ELF 的可执行 `PT_LOAD` 范围内。两个构件即使都叫 `optical`、工位名完全相同，Build ID 不符也会判定 `mismatch`，资料不会被用于归属。`probe-check` 可在评定前独立核对：

```sh
node src/cli.mjs probe-check --elf build/streamline.elf --materials build/streamline.probes.json
# 匹配退出 0；不匹配退出 4 并输出 declared/actual Build ID 与核对码
```

外置资料缺失、身份无法确认或与发行物不匹配时，即使标准输出正常报告工位，评定也只能陈述有证据的观察（输出工位、指令记录、退出状态、日志校验），候选各阶段一律标记为无法归属，案卷结论为 `inconclusive`（CLI 退出码 4）并给出 `probe-materials-missing`、`probe-identity-unverified` 或 `probe-materials-mismatch` 原因。错误资料的原始字节同样会归档为 `candidate.probes.json`，供签收人核对它究竟属于哪个构件。

资料只覆盖部分探针时，复核结果对五个阶段分别给出三种状态：

- `observed`：资料覆盖的探针在实际指令日志中命中，阶段有归属证据（含 `value`，如 `phase=uncertain`、`route=optical`）；
- `not-traversed`：该阶段的全部备选探针都在资料中、捕获正常结束且均未命中——这是“完整资料下确实未经过”；
- `unattributed`：资料未覆盖该阶段（或原始日志被容量上限截断）——资料无法证明归属，**不得描述为没有发生**。

例如缺少两个扫描状态探针时，`phase` 为 `unattributed` 并产生 `probe-coverage-gap` 原因，而被覆盖且命中的 `optical` 工位仍可证实；在 `interrupted` 构件上仅给 `begin`/`end` 资料时，`begin` 为 `observed`、`end` 为 `not-traversed`、其余阶段为 `unattributed`。

签收人只持有案卷即可离线复核：评定会把实际运行的 ELF、（若有）探针资料、全部原始日志、报告与清单写入同一个证据目录。`bundle` 把案卷复制为独立文件夹，之后 `verify` 只读取该文件夹并重算 ELF 身份、资料绑定、探针归属、路径与结论：

```sh
node src/cli.mjs bundle --id <证据ID> --out /path/to/case-file --store evidence-store
node src/cli.mjs verify --id <证据ID> --store /path/to/case-file
```

`verify` 输出的 `probeCorrespondence` 与每条工况的 `referenceStages/candidateStages` 给出构件—资料—实际路径的对应链；篡改归档 ELF、探针资料或日志都会使复核失败。原有带符号案卷（不含 `probeBindings`）继续按 ELF 符号表复核，布局与结论重算保持兼容。

## 工况、构件和结论

工况文件契约可参考 `fixtures/intake.json`。每组含 1–48 个有唯一名称的工况。每个工况提供克、毫伏、千分反射率和条码可读状态。接受范围分别为 0–50000 克、0–60000 毫伏、0–1000 和布尔值。每次程序运行接收这一组四个参数，输出一个换行结束的工位名。预期工位为 `battery`、`optical`、`mixed` 或 `review`，预期扫描状态为 `valid` 或 `uncertain`。默认要求参考固件和待验固件经过相同的业务路径。

构件为保留 GNU Build ID 和探针符号的定址、静态链接 x86-64 ELF。探针约定见实验控制器中的函数。一次工况的可认定运行须观察到扫描开始、扫描状态、工位、确认和结束，且标准输出工位应一致。基于 ELF 的指令地址归属将实际执行与探针对应起来。工位相同但待验读取状态偏离时仍会阻止放行。异常退出、截断、跨线程歧义、错误输出与缺少阶段时保留现有观察，并以证据不足处理。

案卷以工况内容、两个有角色的 ELF 内容、QEMU 版本和采集限制标识；使用外置探针资料时，资料内容与绑定状态也进入证据标识，同一精简 ELF 搭配不同资料（或缺失资料）会形成独立案卷。同一组输入可以重复查询已归档的首次结果。改变采集限制或更换构件会产生独立案卷。运行中止的临时目录对读者不可见。复核会比对保存的 ELF、探针资料、报告与原始日志并重算结果。归档校验面向本机可信目录中的完整性核对。五个短工况的采集、归档与一次复核在同一台离线实验机上须低于 30 秒，复核进程峰值常驻内存不超过 256 MiB（`npm run acceptance` 同时断言这两项预算）。

