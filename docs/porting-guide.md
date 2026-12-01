# 新机型接入指南

本文描述 R13 的接入目标；当前仓库是机制骨架，不读取示例数据，
没有 `qa` 命令，也不支持从自足 manifest 在空目录重建。不得将本指南
当成现有实现已经完成接入验收。

1. 将 buildkit 以 commit 或 tag 固定到独立检出，记录完整 commit；
   不在设备仓复制或修改共享代码。PortingiOS 工作区中 `buildkit/`
   与 `enuma/`、`nuwa/`、`UniXNU/` 同级；从 `enuma/UniXNU-enuma/`
   引用为 `../../buildkit`。
2. 在设备仓准备符合官方 schema 的 `board.toml`、defconfig、补丁
   series 和已固定的源码及工具链，声明并核对外部输入身份和哈希。
3. 在设备仓准备 profile、工具注册和能力声明。注册实际工具与版本，
   按真实依赖声明步骤、输入、输出及能力；不虚构工具或硬件行为。
   `profiles/example/` 仅展示信息组织方式，并非现有解析器的 schema。
4. 通过项目入口将真实 `ToolSpec` 和 target 传给 `buildkit.cli.main`，
   或按 README 使用通用 target；当前骨架没有数据驱动注册器，因此
   零代码接入仍待实现，不应声称仅有数据就能运行。
5. 运行仓库 README 的单元测试和 `python3 -m buildkit.lint_shared`
   （从检出目录的父目录运行或将其加入 `PYTHONPATH`）。R13 所要求的
   完整 `qa`、逐节点同输入 action-key 对照及设备仓副本检查尚待实现；
   接入验收前必须运行其完整套件并全绿。
6. 对照新机型接入前后的共享仓和其他代码 diff，要求零共享代码改动，
   仅新增或修改板级数据；当前步骤 4 的缺口阻止声明该目标已达成。
7. 按 R13 生成不含绝对路径或 `out/` 引用的自足 manifest，在空目录
   从声明输入重建并逐字节比较。现有 `--reproduce` 仅与参考 manifest
   比较现有 target 的输出，并不从 manifest 重建；完整验证尚待实现。
