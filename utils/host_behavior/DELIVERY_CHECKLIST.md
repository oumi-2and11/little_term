# 主机行为监控模块 - 交付清单

## 📦 项目信息

- **项目名称**: 基于主机日志、主机行为、网络流量的恶意攻击行为溯源分析系统
- **模块名称**: 主机行为监控 (Host Behavior Monitoring)
- **负责人**: 成员3 - 主机行为开发
- **版本**: v1.0.0
- **完成日期**: 2026年1月12日
- **状态**: ✅ 开发完成，待联调

## 📁 交付文件清单

### 核心代码文件 (7个)

- [x] `__init__.py` - 模块入口，导出接口
- [x] `collector.py` - 统一采集器接口（⭐核心）
- [x] `windows_monitor.py` - Windows Sysmon 监控实现
- [x] `linux_monitor.py` - Linux Auditd 监控实现
- [x] `parser.py` - 数据解析和规范化
- [x] `detector.py` - 异常行为检测引擎
- [x] `logging_config.py` - 日志配置工具

### 配置文件 (2个)

- [x] `config.yaml` - 模块配置文件
- [x] `sysmon_config.xml` - Sysmon 配置文件

### 测试和示例 (2个)

- [x] `test.py` - 完整测试套件
- [x] `example.py` - 使用示例程序

### 文档文件 (4个)

- [x] `README.md` - 详细使用文档
- [x] `PROJECT_OVERVIEW.md` - 项目总览
- [x] `QUICKSTART.md` - 快速入门指南
- [x] `requirements.txt` - Python 依赖清单

### 交付物统计

- **代码文件**: 7 个
- **配置文件**: 2 个
- **测试文件**: 2 个
- **文档文件**: 4 个
- **总计**: 15 个文件

## ✨ 核心功能实现清单

### 数据采集层

- [x] Windows Sysmon 事件采集
  - [x] 进程创建/终止 (Event ID 1, 5)
  - [x] 网络连接 (Event ID 3)
  - [x] DLL 加载 (Event ID 7)
  - [x] 进程注入 (Event ID 8)
  - [x] 文件操作 (Event ID 11, 23)
  - [x] 注册表操作 (Event ID 12, 13)

- [x] Linux Auditd 日志解析
  - [x] 系统调用监控 (execve, fork, open, etc.)
  - [x] 进程执行监控
  - [x] 文件操作监控
  - [x] /proc 文件系统快照

### 数据处理层

- [x] 数据规范化
  - [x] 统一时间戳格式 (ISO8601 UTC)
  - [x] 统一字段命名
  - [x] 自动添加缺失字段

- [x] 进程树分析
  - [x] 进程父子关系构建
  - [x] 进程调用链追踪
  - [x] 进程树导出（用于可视化）

- [x] ATT&CK 映射
  - [x] 自动技术映射
  - [x] 战术分类
  - [x] 置信度计算

### 威胁检测层

- [x] 无文件攻击检测
  - [x] PowerShell 编码命令
  - [x] 反射加载
  - [x] 内存执行

- [x] 进程注入检测
  - [x] CreateRemoteThread
  - [x] 跨进程内存操作

- [x] 权限提升检测
  - [x] 服务创建
  - [x] 敏感文件访问
  - [x] UAC 绕过

- [x] 横向移动检测
  - [x] PsExec/WMI 执行
  - [x] 远程服务端口连接

- [x] 数据外传检测
  - [x] 异常外部连接
  - [x] 文件传输命令

- [x] 权限维持检测
  - [x] 注册表启动项
  - [x] 计划任务创建

- [x] 防御规避检测
  - [x] 日志清除
  - [x] 安全软件禁用

### 接口层

- [x] 统一采集接口
  - [x] 一次性采集 (`get_single_collection`)
  - [x] 持续监控 (`start/stop`)
  - [x] 事件队列管理 (`get_events`)

- [x] 便捷函数
  - [x] `collect_host_behavior()` - 快速采集
  - [x] `get_process_tree()` - 获取进程树
  - [x] `get_process_chain()` - 获取调用链

## 📊 数据接口合规性

### 输出格式验证

- [x] 返回类型: `List[Dict]`
- [x] 必需字段: `data_source`, `timestamp`, `host_ip`, `event_type`, `entities`
- [x] 时间戳格式: ISO8601 UTC
- [x] 事件类型枚举值符合规范

### 支持的事件类型（10种）

1. [x] `process_create` - 进程创建
2. [x] `process_terminate` - 进程终止
3. [x] `process_injection` - 进程注入
4. [x] `file_create` - 文件创建
5. [x] `file_modify` - 文件修改
6. [x] `file_delete` - 文件删除
7. [x] `file_read` - 文件读取
8. [x] `registry_set_value` - 注册表修改
9. [x] `image_load` - DLL加载
10. [x] `network_connection` - 网络连接

## 🧪 测试覆盖

### 测试套件 (5个测试)

- [x] 基本采集功能测试
- [x] 持续采集功能测试
- [x] 恶意行为检测测试
- [x] 进程树构建测试
- [x] 接口合规性验证

### 示例程序 (5个示例)

- [x] 一次性采集示例
- [x] 持续监控示例
- [x] 进程树分析示例
- [x] 威胁检测演示
- [x] 数据导出示例

## 📚 文档完整性

- [x] README.md - 详细使用文档（包含故障排除）
- [x] PROJECT_OVERVIEW.md - 项目总览和技术亮点
- [x] QUICKSTART.md - 5分钟快速入门
- [x] 代码注释 - 所有函数都有 docstring
- [x] 配置说明 - config.yaml 中有详细注释

## 🎯 项目亮点

### 技术亮点

1. ⭐⭐⭐ **无文件攻击检测** - 内存马、反射加载、编码命令
2. ⭐⭐⭐ **进程注入检测** - CreateRemoteThread、内存操作
3. ⭐⭐ **进程树分析** - 完整父子关系、调用链追踪
4. ⭐⭐ **ATT&CK 自动映射** - 自动技术和战术分类

### 工程亮点

1. ✅ 跨平台支持 (Windows + Linux)
2. ✅ 统一接口设计（便于团队协作）
3. ✅ 完整的测试和文档
4. ✅ 易于扩展的架构
5. ✅ 符合团队数据接口规范

## 🔄 后续工作

### 待团队完成

- [ ] 与主机日志模块（成员2）联调
- [ ] 与网络流量模块（成员4）联调
- [ ] 与后端存储模块（成员5）对接
- [ ] 在靶场环境（成员7）中验证
- [ ] 集成到前端展示（成员6）

### 优化建议

- [ ] 添加更多 ATT&CK 技术映射
- [ ] 优化内存占用（进程缓存）
- [ ] 添加配置热更新功能
- [ ] 支持分布式部署

## ✅ 验收标准

### 功能验收

- [x] 能在 Windows 和 Linux 上正常运行
- [x] 能采集到系统行为数据
- [x] 能检测常见恶意行为
- [x] 输出格式符合团队接口规范
- [x] 所有测试通过

### 代码质量

- [x] 代码结构清晰，模块化设计
- [x] 所有函数都有注释
- [x] 异常处理完善
- [x] 日志记录完整

### 文档质量

- [x] 使用文档详细
- [x] 示例代码完整
- [x] 故障排除指南完善
- [x] 接口说明清晰

## 📝 使用建议

### 给团队其他成员

1. **成员2（日志开发）**: 
   - 可参考本模块的数据规范化代码（parser.py）
   - 使用相同的时间戳格式和字段命名

2. **成员5（后端开发）**:
   - 直接调用 `collect_host_behavior()` 获取数据
   - 数据格式已符合规范，可直接入库

3. **成员6（前端开发）**:
   - 使用 `get_process_tree()` 获取进程树用于可视化
   - `detections` 字段包含威胁信息，可用于告警展示

4. **成员7（测试）**:
   - 在靶场中使用攻击工具，验证检测效果
   - 查看 `example.py` 了解如何实时监控

## 🎓 学习资源

- [Sysmon 官方文档](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Linux Auditd 指南](https://linux-audit.com/)
- [MITRE ATT&CK 框架](https://attack.mitre.org/)

## 📞 联系方式

- **负责人**: 成员3 - 主机行为开发
- **模块路径**: `utils/host_behavior/`
- **入口函数**: `HostBehaviorCollector`

---

## ✍️ 签收确认

- [ ] 组长已审核代码
- [ ] 后端开发已确认接口
- [ ] 前端开发已确认数据格式
- [ ] 测试人员已验证功能

---

**交付日期**: 2026年1月12日
**状态**: 🟢 Ready for Integration
**下一步**: 团队联调测试
