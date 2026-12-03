# \# OpsPilot V1.2 — API 接口文档

# 

# \*\*版本：\*\* 1.2.0  

# \*\*接口类型：\*\* REST API  

# \*\*后端框架：\*\* FastAPI  

# \*\*数据存储：\*\* SQLite  

# \*\*AI 服务：\*\* DeepSeek  

# \*\*执行模式：\*\* 安全模拟执行

# 

# \---

# 

# \## 1. 服务地址

# 

# 本地开发环境：

# 

# ```text

# http://127.0.0.1:8000

# ```

# 

# API 文档入口：

# 

# | 文档 | 地址 |

# |---|---|

# | Swagger UI | `/docs` |

# | ReDoc | `/redoc` |

# | OpenAPI JSON | `/openapi.json` |

# | 健康检查 | `/healthz` |

# 

# \## 2. 认证机制

# 

# 除登录和健康检查外，所有业务 API 均需要登录认证。

# 

# 请求头：

# 

# ```http

# Authorization: Bearer <access\_token>

# Content-Type: application/json

# ```

# 

# \### 2.1 用户角色

# 

# | 角色 | 标识 | 权限说明 |

# |---|---|---|

# | 管理员 | ADMIN | 全局管理及审计权限 |

# | 工程师 | ENGINEER | 服务器查询及授权操作 |

# | 普通用户 | USER | 授权范围内的查询操作 |

# | 负责人 | LEADER | 授权范围内的查询操作 |

# 

# \### 2.2 登录安全

# 

# \- 密码使用 scrypt 校验。

# \- 登录失败会记录审计事件。

# \- 同一来源 IP 在 5 分钟窗口内失败达到 10 次，会被限制登录 5 分钟。

# \- 登录成功后清除该 IP 的失败记录。

# \- Token 过期时间由 `OPSPILOT\_TOKEN\_TTL` 配置。

# \- 账号被禁用或角色发生变化时，原 Token 将无法继续通过身份验证。

# 

# \---

# 

# \## 3. API 接口列表

# 

# | 方法 | 接口 | 功能 | 认证 |

# |---|---|---|---|

# | GET | `/healthz` | 健康检查 | 否 |

# | POST | `/api/auth/login` | 用户登录 | 否 |

# | GET | `/api/me` | 当前用户信息 | 是 |

# | GET | `/api/servers` | 查询启用服务器 | 是 |

# | GET | `/api/commands` | 查询指令白名单 | 是 |

# | POST | `/api/assistant/chat` | AI 自然语言交互 | 是 |

# | POST | `/api/executions/prepare` | 创建执行请求 | 是 |

# | POST | `/api/executions/{execution\_id}/confirm` | 二次确认 | 是 |

# | GET | `/api/executions/{execution\_id}` | 查询执行记录 | 是 |

# | GET | `/api/audit` | 查询审计日志 | 管理员 |

# | GET | `/api/audit/verify` | 验证审计链 | 管理员 |

# 

# \---

# 

# \## 4. 健康检查

# 

# \### GET `/healthz`

# 

# 无需登录。

# 

# 响应示例：

# 

# ```json

# {

# &#x20; "status": "ok",

# &#x20; "service": "opspilot-secure-engine",

# &#x20; "version": "1.2.0"

# }

# ```

# 

# \---

# 

# \## 5. 用户登录

# 

# \### POST `/api/auth/login`

# 

# 请求：

# 

# ```json

# {

# &#x20; "username": "engineer",

# &#x20; "password": "your\_password"

# }

# ```

# 

# 字段说明：

# 

# | 字段 | 类型 | 必填 | 限制 |

# |---|---|---|---|

# | username | string | 是 | 3–64 字符 |

# | password | string | 是 | 1–256 字符 |

# 

# 成功响应示例：

# 

# ```json

# {

# &#x20; "access\_token": "<access\_token>",

# &#x20; "token\_type": "bearer",

# &#x20; "expires\_in": 3600,

# &#x20; "user": {

# &#x20;   "id": "<user\_id>",

# &#x20;   "username": "engineer",

# &#x20;   "role": "ENGINEER",

# &#x20;   "display\_name": "工程师"

# &#x20; }

# }

# ```

# 

# 主要错误：

# 

# \- `401`：账号或密码错误，或账号已禁用。

# \- `429`：登录尝试过于频繁。

# 

# \---

# 

# \## 6. 查询当前用户

# 

# \### GET `/api/me`

# 

# 请求头需要携带 Token。

# 

# 成功响应字段：

# 

# ```json

# {

# &#x20; "id": "<user\_id>",

# &#x20; "username": "engineer",

# &#x20; "display\_name": "工程师",

# &#x20; "role": "ENGINEER"

# }

# ```

# 

# \---

# 

# \## 7. 查询服务器资产

# 

# \### GET `/api/servers`

# 

# 返回当前启用的服务器资产。

# 

# 成功响应示例：

# 

# ```json

# \[

# &#x20; {

# &#x20;   "id": "<server\_id>",

# &#x20;   "name": "生产应用节点01",

# &#x20;   "ip": "192.168.1.10",

# &#x20;   "environment": "PRODUCTION",

# &#x20;   "enabled": 1

# &#x20; }

# ]

# ```

# 

# 只有数据库中启用的服务器会出现在返回结果中。

# 

# \---

# 

# \## 8. 查询指令白名单

# 

# \### GET `/api/commands`

# 

# 返回系统指令定义及启用状态。

# 

# 成功响应字段：

# 

# | 字段 | 说明 |

# |---|---|

# | code | 指令代码 |

# | name | 指令名称 |

# | risk | 风险等级 |

# | roles | 允许执行的角色 |

# | enabled | 当前是否启用 |

# | requires\_confirmation | 是否需要二次确认 |

# | parameters | 所需参数 |

# 

# \### 8.1 当前指令清单

# 

# | 指令代码 | 名称 | 风险 | 允许角色 | 二次确认 |

# |---|---|---|---|---|

# | CMD\_HEALTH\_001 | 综合健康检查 | LOW | 全部角色 | 否 |

# | CMD\_CPU\_001 | 查询 CPU | LOW | 全部角色 | 否 |

# | CMD\_MEM\_001 | 查询内存 | LOW | 全部角色 | 否 |

# | CMD\_DISK\_001 | 查询磁盘 | LOW | 全部角色 | 否 |

# | CMD\_SVC\_001 | 查询服务状态 | LOW | 全部角色 | 否 |

# | CMD\_HOST\_REBOOT\_001 | 重启服务器 | HIGH | ADMIN、ENGINEER | 是 |

# 

# 服务状态查询需要 `service\_name` 参数，其余当前指令不需要额外参数。

# 

# \---

# 

# \## 9. AI 自然语言交互

# 

# \### POST `/api/assistant/chat`

# 

# 通过 DeepSeek 识别用户意图，并由后端安全执行引擎进行验证。

# 

# 请求：

# 

# ```json

# {

# &#x20; "message": "查询生产应用节点01的CPU使用率"

# }

# ```

# 

# 字段：

# 

# | 字段 | 类型 | 必填 | 限制 |

# |---|---|---|---|

# | message | string | 是 | 1–2000 字符 |

# 

# \### 9.1 普通对话

# 

# ```json

# {

# &#x20; "type": "chat",

# &#x20; "message": "你好，我可以帮助你查询服务器状态。"

# }

# ```

# 

# \### 9.2 需要补充信息

# 

# ```json

# {

# &#x20; "type": "clarify",

# &#x20; "message": "请提供需要查询的服务器名称。"

# }

# ```

# 

# \### 9.3 普通指令执行结果

# 

# ```json

# {

# &#x20; "type": "execution\_result",

# &#x20; "message": "已识别为查询服务器CPU使用率。",

# &#x20; "execution": {

# &#x20;   "execution\_id": "<execution\_id>",

# &#x20;   "state": "COMPLETED",

# &#x20;   "requires\_confirmation": false,

# &#x20;   "result": {}

# &#x20; }

# }

# ```

# 

# \### 9.4 高危操作确认

# 

# ```json

# {

# &#x20; "type": "confirmation\_required",

# &#x20; "message": "已识别为服务器重启请求。",

# &#x20; "execution": {

# &#x20;   "execution\_id": "<execution\_id>",

# &#x20;   "state": "WAITING\_CONFIRM",

# &#x20;   "requires\_confirmation": true,

# &#x20;   "expires\_in": 180,

# &#x20;   "operation": "重启服务器",

# &#x20;   "server": {

# &#x20;     "name": "生产应用节点01",

# &#x20;     "ip": "192.168.1.10"

# &#x20;   },

# &#x20;   "warning": "高危操作，请核对目标服务器。当前执行器仅模拟，不会连接 SSH 或执行系统命令。"

# &#x20; }

# }

# ```

# 

# \### 9.5 AI 安全边界

# 

# AI 只负责意图识别，不负责直接生成或执行 Shell 命令。

# 

# 后端会重新验证：

# 

# 1\. 指令是否存在于启用的白名单。

# 2\. 目标服务器是否属于启用资产。

# 3\. 用户角色是否有权限。

# 4\. 参数名称是否与指令定义完全一致。

# 5\. 高危指令是否需要二次确认。

# 

# AI 服务暂时不可用时返回 `503`。

# 

# \---

# 

# \## 10. 创建执行请求

# 

# \### POST `/api/executions/prepare`

# 

# 请求：

# 

# ```json

# {

# &#x20; "command\_code": "CMD\_CPU\_001",

# &#x20; "server\_ip": "192.168.1.10",

# &#x20; "parameters": {}

# }

# ```

# 

# 字段说明：

# 

# | 字段 | 类型 | 必填 | 说明 |

# |---|---|---|---|

# | command\_code | string | 是 | 白名单指令代码 |

# | server\_ip | string | 是 | 目标服务器 IP |

# | parameters | object | 否 | 指令所需参数，值为字符串 |

# 

# 服务状态查询示例：

# 

# ```json

# {

# &#x20; "command\_code": "CMD\_SVC\_001",

# &#x20; "server\_ip": "192.168.1.10",

# &#x20; "parameters": {

# &#x20;   "service\_name": "ExampleService"

# &#x20; }

# }

# ```

# 

# 注意：`server\_ip` 单独放在顶层，不应重复放入 `parameters`。

# 

# \### 10.1 普通指令成功

# 

# ```json

# {

# &#x20; "execution\_id": "<execution\_id>",

# &#x20; "state": "COMPLETED",

# &#x20; "requires\_confirmation": false,

# &#x20; "result": {}

# }

# ```

# 

# \### 10.2 高危指令等待确认

# 

# ```json

# {

# &#x20; "execution\_id": "<execution\_id>",

# &#x20; "state": "WAITING\_CONFIRM",

# &#x20; "requires\_confirmation": true,

# &#x20; "expires\_in": 180,

# &#x20; "operation": "重启服务器",

# &#x20; "server": {

# &#x20;   "name": "生产应用节点01",

# &#x20;   "ip": "192.168.1.10"

# &#x20; },

# &#x20; "warning": "高危操作，请核对目标服务器。当前执行器仅模拟，不会连接 SSH 或执行系统命令。"

# }

# ```

# 

# \---

# 

# \## 11. 高危操作二次确认

# 

# \### POST `/api/executions/{execution\_id}/confirm`

# 

# 请求路径：

# 

# ```text

# /api/executions/<execution\_id>/confirm

# ```

# 

# 请求体：

# 

# ```json

# {

# &#x20; "confirm": true

# }

# ```

# 

# 字段：

# 

# | 字段 | 类型 | 必填 | 说明 |

# |---|---|---|---|

# | confirm | boolean | 是 | true 确认，false 取消 |

# 

# \### 11.1 确认成功

# 

# ```json

# {

# &#x20; "execution\_id": "<execution\_id>",

# &#x20; "state": "COMPLETED",

# &#x20; "result": {},

# &#x20; "message": "二次确认通过；模拟执行完成，未连接真实主机"

# }

# ```

# 

# \### 11.2 用户取消

# 

# ```json

# {

# &#x20; "execution\_id": "<execution\_id>",

# &#x20; "state": "CANCELLED",

# &#x20; "message": "已取消，未执行操作"

# }

# ```

# 

# \### 11.3 二次确认安全规则

# 

# \- 确认请求必须由原始发起用户提交。

# \- 确认有效期为 180 秒。

# \- 超时后状态变为 `EXPIRED`。

# \- 已处理请求不能重复确认。

# \- 确认阶段重新检查角色、指令启用状态、服务器状态和参数。

# \- 复核失败时操作被拦截。

# \- 确认与取消都会产生审计记录。

# 

# \---

# 

# \## 12. 查询执行记录

# 

# \### GET `/api/executions/{execution\_id}`

# 

# 请求：

# 

# ```text

# GET /api/executions/<execution\_id>

# ```

# 

# 权限：

# 

# \- ADMIN：可以查询全局执行记录。

# \- 其他角色：只能查询本人发起的执行记录。

# 

# 成功响应示例：

# 

# ```json

# {

# &#x20; "id": "<execution\_id>",

# &#x20; "username": "engineer",

# &#x20; "role": "ENGINEER",

# &#x20; "command\_code": "CMD\_CPU\_001",

# &#x20; "state": "COMPLETED",

# &#x20; "created\_at": "<timestamp>",

# &#x20; "confirmed\_at": null,

# &#x20; "result": {}

# }

# ```

# 

# 不存在或无权访问时返回 `404`。

# 

# \---

# 

# \## 13. 查询审计日志

# 

# \### GET `/api/audit`

# 

# 仅 ADMIN 可访问。

# 

# 可选查询参数：

# 

# | 参数 | 类型 | 默认值 | 限制 |

# |---|---|---|---|

# | limit | integer | 100 | 1–500 |

# 

# 请求示例：

# 

# ```text

# GET /api/audit?limit=100

# ```

# 

# 返回最近的审计事件，按审计链索引倒序排列。

# 

# 主要字段：

# 

# \- at

# \- username

# \- role

# \- action

# \- detail

# \- status

# \- request\_id

# 

# \---

# 

# \## 14. 审计链验证

# 

# \### GET `/api/audit/verify`

# 

# 仅 ADMIN 可访问。

# 

# 请求不需要参数。

# 

# 接口调用审计锚点验证逻辑，返回当前审计链验证结果。

# 

# 实际响应字段以当前 `verify\_audit\_anchor()` 实现为准。

# 

# \---

# 

# \## 15. HTTP 状态码

# 

# | 状态码 | 含义 | 常见场景 |

# |---|---|---|

# | 200 | 成功 | 请求处理完成 |

# | 401 | 未认证 | Token 缺失、无效或账号状态变化 |

# | 403 | 权限拒绝 | 角色不足、指令禁用或二次确认复核失败 |

# | 404 | 资源不存在 | 指令不存在、执行记录不可访问 |

# | 409 | 状态冲突 | 执行请求已处理，不能重复确认 |

# | 410 | 请求已过期 | 二次确认超过 180 秒 |

# | 422 | 参数校验失败 | 请求字段或业务参数不符合要求 |

# | 429 | 请求过于频繁 | 登录失败次数触发限制 |

# | 500 | 服务内部错误 | 固定处理器执行异常 |

# | 503 | 服务暂不可用 | AI 意图识别服务不可用 |

# 

# \---

# 

# \## 16. 执行状态说明

# 

# | 状态 | 含义 |

# |---|---|

# | WAITING\_CONFIRM | 等待二次确认 |

# | COMPLETED | 模拟执行完成 |

# | FAILED | 执行处理失败 |

# | CANCELLED | 用户取消 |

# | EXPIRED | 确认超时 |

# | REJECTED | 二次确认复核失败 |

# 

# \---

# 

# \## 17. 安全执行架构

# 

# ```text

# 用户

# &#x20; |

# &#x20; v

# FastAPI API

# &#x20; |

# &#x20; v

# Bearer Token 身份认证

# &#x20; |

# &#x20; v

# RBAC 角色权限检查

# &#x20; |

# &#x20; v

# DeepSeek 意图识别

# &#x20; |

# &#x20; v

# 指令白名单检查

# &#x20; |

# &#x20; v

# 服务器资产检查

# &#x20; |

# &#x20; v

# 参数二次校验

# &#x20; |

# &#x20; v

# 安全执行引擎

# &#x20; |

# &#x20; +---- 普通指令：模拟执行

# &#x20; |

# &#x20; +---- 高危指令：等待二次确认

# &#x20; |

# &#x20; v

# SQLite 执行记录与审计链

# ```

# 

# \### 重要安全边界

# 

# 当前 V1.2 为模拟执行版本：

# 

# \- 不连接真实服务器 SSH。

# \- 不调用 Shell。

# \- 不调用 `subprocess` 执行系统命令。

# \- 不执行真实服务器重启。

# \- 不将 AI 输出直接作为系统命令执行。

# \- 返回的服务器监控数据为模拟数据，不代表真实服务器当前状态。

# 

# \---

# 

# \## 18. 当前测试状态

# 

# 截至 2026-12-02：

# 

# \- 后端单元测试：37 项通过。

# \- DeepSeek AI 接口：已完成真实接口调用测试。

# \- 普通查询执行流程：已验证。

# \- 高危指令二次确认机制：已实现。

# \- 审计记录与审计链验证：已实现。

# 

# 测试命令：

# 

# ```cmd

# python -m unittest discover -s tests -p "test\*.py" -v

# ```

# 

# \---

# 

# \## 19. 后续开发方向

# 

# 1\. 前端完整集成 API。

# 2\. SSH 连接模块及真实执行隔离层。

# 3\. 生产环境部署和 HTTPS。

# 4\. 密钥安全管理与定期轮换。

# 5\. 数据库备份及灾难恢复。

# 6\. 外部审计存储。

# 7\. 监控、告警及运行状态管理。

# 

# \*\*文档版本：V1.2.0\*\*  

# \*\*项目：OpsPilot Secure Operations Platform\*\*

