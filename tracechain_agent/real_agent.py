"""真实 AI Agent CLI 的受控启动描述与流式语义归一化。

本模块只描述已知供应商 CLI，不读取凭据，也不执行模型调用。实际执行由
``provider_runner`` 完成，并且必须由验收脚本显式传入同意开关。
"""
from __future__ import annotations

from pathlib import Path
import os
import platform
import shutil
from typing import Any, Iterable


SUPPORTED_PROVIDERS = ("codex", "claude")


def native_linux_executable(path: Path | None) -> bool:
    """WSL 能发现 Windows PATH，但 Windows 进程不属于可观测的 Linux 进程树。"""
    if path is None or not path.is_file() or not os.access(path, os.X_OK):
        return False
    normalized = path.as_posix().lower()
    if normalized.startswith("/mnt/") or path.suffix.lower() in {".exe", ".cmd", ".bat", ".ps1"}:
        return False
    return True


def resolve_executable(provider: str, requested: str | None = None) -> Path | None:
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"不支持的真实 Agent：{provider}")
    candidate = requested or provider
    resolved = shutil.which(candidate)
    if resolved is None:
        path = Path(candidate).expanduser()
        resolved = str(path.resolve()) if path.is_file() else None
    return Path(resolved).resolve() if resolved else None


def provider_command(provider: str, executable: Path, workspace: Path, model: str | None = None) -> list[str]:
    """构造不包含 Prompt 或凭据的固定命令。

    默认仍使用 Codex 的工作区沙箱。Docker Desktop 无法在容器内再次创建
    Bubblewrap 用户命名空间，因此比赛容器可以显式把隔离边界上移到一次性
    容器。该模式只允许在入口脚本声明的临时容器中启用，避免宿主环境误用。
    """
    binary = str(executable.resolve())
    root = str(workspace.resolve())
    if provider == "codex":
        sandbox = os.environ.get("TRACECHAIN_PROVIDER_SANDBOX", "workspace-write").strip()
        if sandbox not in {"read-only", "workspace-write", "danger-full-access"}:
            raise ValueError(f"不支持的 Codex 沙箱模式：{sandbox}")
        if sandbox == "danger-full-access" and os.environ.get("TRACECHAIN_EPHEMERAL_CONTAINER") != "1":
            raise ValueError("danger-full-access 只允许在 TraceChain 一次性比赛容器中使用")
        if model is not None and (not model.strip() or any(character.isspace() for character in model)):
            raise ValueError("模型标识必须是非空且不含空白的单个参数")
        command = [
            binary, "exec", "--json", "--skip-git-repo-check",
            "--sandbox", sandbox, "-C", root,
        ]
        if model:
            command.extend(["--model", model])
        return [*command, "-"]
    if provider == "claude":
        raise ValueError("Claude Code 尚未接入可证明的工作区级系统沙箱，禁止直接执行工具验收")
    raise ValueError(f"不支持的真实 Agent：{provider}")


def live_agent_preflight(
    *, provider: str, executable: str | None, workspace: Path,
    consent_live_agent: bool,
) -> tuple[dict[str, bool], list[str], Path | None]:
    """只做无副作用检查；不探测登录状态，以免触发网络或凭据读取。"""
    resolved = resolve_executable(provider, executable)
    checks = {
        "linux_runtime": platform.system() == "Linux",
        "explicit_live_agent_consent": consent_live_agent,
        "provider_executable_available": bool(resolved and resolved.is_file()),
        "provider_executable_native_linux": native_linux_executable(resolved) if platform.system() == "Linux" else False,
        "provider_workspace_sandbox_supported": provider == "codex",
        "controlled_workspace_exists": workspace.resolve().is_dir(),
    }
    blockers: list[str] = []
    if not checks["linux_runtime"]:
        blockers.append("真实 Agent 必须与 eBPF 采集器运行在同一 Linux 内核环境")
    if not checks["explicit_live_agent_consent"]:
        blockers.append("未提供 --consent-live-agent；不会使用现有登录凭据或产生模型调用费用")
    if not checks["provider_executable_available"]:
        blockers.append(f"Linux 环境中未找到 {provider} CLI")
    elif not checks["provider_executable_native_linux"]:
        blockers.append(f"发现的 {provider} CLI 不是 Linux 原生程序；WSL 不能用 Linux eBPF 观测 Windows Agent 进程")
    if not checks["provider_workspace_sandbox_supported"]:
        blockers.append("Claude Code 适配器只完成流式语义解析，尚无可证明的工作区级系统沙箱；本轮只允许 Codex CLI 真实验收")
    if not checks["controlled_workspace_exists"]:
        blockers.append("受控工作区不存在")
    return checks, blockers, resolved


def _text_blocks(content: Any) -> Iterable[str]:
    if isinstance(content, str):
        yield content
    elif isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                yield block["text"]


def provider_actions(provider: str, row: dict[str, Any]) -> list[dict[str, str]]:
    """把供应商流式 JSON 转成最小语义动作，绝不返回命令正文。"""
    actions: list[dict[str, str]] = []
    if provider == "codex":
        event_type = str(row.get("type") or "")
        item = row.get("item") if isinstance(row.get("item"), dict) else {}
        item_type = str(item.get("type") or "")
        call_id = str(item.get("id") or row.get("id") or "")
        if event_type == "item.started" and item_type in {"command_execution", "mcp_tool_call"}:
            actions.append({"kind": "tool_start", "call_id": call_id, "tool": "shell" if item_type == "command_execution" else "mcp"})
        elif event_type == "item.completed" and item_type in {"command_execution", "mcp_tool_call"}:
            actions.append({"kind": "tool_end", "call_id": call_id, "tool": "shell" if item_type == "command_execution" else "mcp", "status": str(item.get("status") or "completed")})
        elif event_type == "item.completed" and item_type == "agent_message":
            text = item.get("text")
            if isinstance(text, str) and text:
                actions.append({"kind": "response", "text": text})
    elif provider == "claude":
        event_type = str(row.get("type") or "")
        message = row.get("message") if isinstance(row.get("message"), dict) else {}
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    actions.append({"kind": "tool_start", "call_id": str(block.get("id") or ""), "tool": str(block.get("name") or "tool")})
        if event_type == "result" and isinstance(row.get("result"), str) and row["result"]:
            actions.append({"kind": "response", "text": row["result"]})
        elif event_type == "assistant":
            text = "".join(_text_blocks(content))
            if text:
                actions.append({"kind": "response", "text": text})
        if event_type == "user" and isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    actions.append({"kind": "tool_end", "call_id": str(block.get("tool_use_id") or ""), "tool": "tool", "status": "completed"})
    else:
        raise ValueError(f"不支持的真实 Agent：{provider}")
    return actions


def redacted_provider_record(provider: str, row: dict[str, Any]) -> dict[str, Any]:
    """保留供应商事件形状证明，但去掉 Prompt、回答、命令、工具输入和输出。"""
    item = row.get("item") if isinstance(row.get("item"), dict) else {}
    message = row.get("message") if isinstance(row.get("message"), dict) else {}
    return {
        "provider": provider,
        "type": str(row.get("type") or "unknown"),
        "item_type": str(item.get("type") or ""),
        "item_id": str(item.get("id") or ""),
        "message_role": str(message.get("role") or ""),
        "has_content": bool(item.get("text") or message.get("content") or row.get("result")),
        "redacted": True,
    }
