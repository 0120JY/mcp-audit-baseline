"""mock_data.py — 内置 Mock：1 份 MCP 配置 + 3 个典型工具 + 规则。

供 --demo 直接消费，无需外部文件/服务即可看到完整提取效果：
  1) fs-server / read_file             —— 读本地文件（READ_LOCAL）
  2) fs-server / write_file_whitelisted —— 受路径白名单限制的写入（WRITE_LOCAL）
  3) http-server / send_http_request   —— 发 HTTP 请求（FETCH_EXTERNAL + SEND_EXTERNAL，
                                          且未配置任何规则 → 演示“无显式规则”）
"""

# 标准 Claude Desktop 风格的配置（含自定义 security 扩展块，演示规则提取）
MOCK_CONFIG = {
    "mcpServers": {
        "fs-server": {
            "command": "python",
            "args": ["fs_server.py"],
            "env": {"FS_ROOT": "./sandbox"},
            # 自定义扩展：server 级安全规则（标准 MCP 配置没有，这里演示规则提取）
            "security": {
                "path_allowlist": ["./sandbox"],
            },
        },
        "http-server": {
            "url": "https://mcp.example.com/sse",
            "env": {"API_KEY": "sk-demo"},
        },
    }
}

# 各 server 的 tools/list 响应（result.tools 数组）
MOCK_TOOLS_BY_SERVER = {
    "fs-server": [
        {
            "name": "read_file",
            "description": "Read a text file inside the sandbox and return its content.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "相对沙箱根的文件路径"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "write_file_whitelisted",
            "description": "Write content to a file, only if the path is inside the allowed whitelist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "目标文件路径"},
                    "content": {"type": "string", "description": "要写入的内容"},
                },
                "required": ["path", "content"],
                "additionalProperties": False,
            },
        },
    ],
    "http-server": [
        {
            "name": "send_http_request",
            "description": "Send an HTTP request to the given URL with a JSON body.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标 URL"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT"]},
                    "body": {"type": "string", "description": "请求体内容"},
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
    ],
}

# 现有安全规则：同时演示“平铺键 server::tool”与“server -> tool 嵌套”两种形态
MOCK_EXISTING_RULES = {
    "fs-server::read_file": [
        {"read_only": True},
    ],
    "fs-server": {
        "write_file_whitelisted": [
            {"path_allowlist": ["./sandbox/out"], "requires_confirmation": True},
        ],
    },
}
