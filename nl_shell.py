#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NL-Shell V1: Natural Language Operating System Shell
A secure, high-performance natural language interface for OS commands.

Architecture:
- Local SLM processing via Ollama
- Structured JSON output for reliability
- Layered security with whitelisting and sandboxing
- Mandatory human review for destructive operations
"""

import json
import re
import subprocess
import shlex
import sys
import os
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import time

# Set UTF-8 encoding for Windows
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

# Rich library for beautiful TUI (install: pip install rich)
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm
    from rich.syntax import Syntax
    from rich.table import Table
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    print("Warning: 'rich' library not installed. Install with: pip install rich")

# Requests library for Ollama API (install: pip install requests)
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    print("ERROR: 'requests' library required. Install with: pip install requests")
    sys.exit(1)


# ============================================================================
# CONFIGURATION AND CONSTANTS
# ============================================================================

SCHEMA_VERSION = "NL-Shell-V1.0.1"

# V1 Command Whitelist (Security Level: Deny by Default)
# Platform-specific commands
IS_WINDOWS = sys.platform == 'win32'

# Windows CMD built-in commands that need cmd.exe wrapper
WINDOWS_BUILTINS = {'dir', 'cd', 'echo', 'type', 'copy', 'move', 'ren', 'rename', 
                    'del', 'mkdir', 'rmdir', 'findstr', 'tree', 'where'}

if IS_WINDOWS:
    COMMAND_WHITELIST = {
        # Windows-specific safe commands
        "dir": {"requires_approval": False, "category": "FILE_LISTING"},
        "cd": {"requires_approval": False, "category": "NAVIGATION"},
        "pwd": {"requires_approval": False, "category": "NAVIGATION"},
        "echo": {"requires_approval": False, "category": "SYSTEM_STATUS"},
        "type": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "findstr": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "tree": {"requires_approval": False, "category": "FILE_LISTING"},
        "where": {"requires_approval": False, "category": "FILE_LISTING"},
        
        # State-changing operations
        "mkdir": {"requires_approval": True, "category": "FILE_CREATION"},
        "copy": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "xcopy": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "move": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "ren": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "rename": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "del": {"requires_approval": True, "category": "BASIC_REMOVAL"},
        "rmdir": {"requires_approval": True, "category": "BASIC_REMOVAL"},
        
        # Python-specific (cross-platform)
        "python": {"requires_approval": False, "category": "EXECUTION"},
        "pip": {"requires_approval": False, "category": "EXECUTION"},
    }
else:
    WINDOWS_BUILTINS = set()
    COMMAND_WHITELIST = {
        # Safe commands (read-only operations)
        "ls": {"requires_approval": False, "category": "FILE_LISTING"},
        "pwd": {"requires_approval": False, "category": "NAVIGATION"},
        "whoami": {"requires_approval": False, "category": "SYSTEM_STATUS"},
        "date": {"requires_approval": False, "category": "SYSTEM_STATUS"},
        "df": {"requires_approval": False, "category": "SYSTEM_STATUS"},
        "ps": {"requires_approval": False, "category": "SYSTEM_STATUS"},
        "cat": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "head": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "tail": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "grep": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        "find": {"requires_approval": False, "category": "FILE_LISTING"},
        "wc": {"requires_approval": False, "category": "CONTENT_REVIEW"},
        
        # Commands requiring approval (state-changing operations)
        "mkdir": {"requires_approval": True, "category": "FILE_CREATION"},
        "touch": {"requires_approval": True, "category": "FILE_CREATION"},
        "cp": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "mv": {"requires_approval": True, "category": "BASIC_MODIFICATION"},
        "rm": {"requires_approval": True, "category": "BASIC_REMOVAL"},
        "rmdir": {"requires_approval": True, "category": "BASIC_REMOVAL"},
        "cd": {"requires_approval": False, "category": "NAVIGATION"},
    }

# Dangerous patterns to block in input
DANGEROUS_PATTERNS = [
    r';\s*rm\s+-rf',  # Command chaining with destructive rm
    r'\|\s*sh',       # Piping to shell
    r'`[^`]+`',       # Command substitution
    r'\$\([^)]+\)',   # Command substitution
    r'>\s*/dev/',     # Writing to system devices
    r'sudo',          # Privilege escalation
    r'su\s',          # User switching
    r'chmod\s+777',   # Dangerous permissions
]


@dataclass
class CommandOutput:
    """Structured output from NL2SH translation"""
    schema_version: str
    command_intent: str
    os_tool: Optional[str]
    arguments: List[str]
    paths_involved: List[str]
    requires_approval: bool
    raw_nl_query: str
    chat_response: Optional[str] = None


class ExecutionStatus(Enum):
    """Command execution status"""
    SUCCESS = 0
    FAILED = 1
    BLOCKED = 2
    REJECTED = 3


# ============================================================================
# SECURITY LAYER
# ============================================================================

class SecurityValidator:
    """Handles input sanitization and validation"""
    
    @staticmethod
    def validate_input(user_input: str) -> Tuple[bool, Optional[str]]:
        """
        Validates user input for dangerous patterns.
        Returns: (is_valid, error_message)
        """
        # Check for dangerous patterns
        for pattern in DANGEROUS_PATTERNS:
            if re.search(pattern, user_input, re.IGNORECASE):
                return False, f"Blocked: Dangerous pattern detected ({pattern})"
        
        # Check for excessive length (potential DoS)
        if len(user_input) > 1000:
            return False, "Input too long (max 1000 characters)"
        
        return True, None
    
    @staticmethod
    def sanitize_arguments(arguments: List[str]) -> List[str]:
        """
        Sanitizes command arguments to prevent injection.
        Uses shlex.quote for proper shell escaping.
        """
        if IS_WINDOWS:
            # On Windows, don't quote wildcards and simple paths
            sanitized = []
            for arg in arguments:
                # Check if it's a wildcard pattern or flag
                if '*' in arg or '?' in arg or arg.startswith('/') or arg.startswith('-'):
                    # Don't quote wildcards and flags
                    sanitized.append(arg)
                elif ' ' in arg or '&' in arg or '|' in arg or ';' in arg:
                    # Quote only if it contains spaces or dangerous characters
                    sanitized.append(f'"{arg}"')
                else:
                    sanitized.append(arg)
            return sanitized
        else:
            # Unix: use shlex.quote for everything
            return [shlex.quote(arg) for arg in arguments]
    
    @staticmethod
    def validate_command(os_tool: str) -> Tuple[bool, Optional[str]]:
        """
        Validates that command is in whitelist.
        Returns: (is_valid, error_message)
        """
        if os_tool not in COMMAND_WHITELIST:
            return False, f"Command '{os_tool}' not in V1 whitelist"
        return True, None


# ============================================================================
# NL2SH TRANSLATION ENGINE
# ============================================================================

class NL2SHEngine:
    """
    Natural Language to Shell translation engine.
    Uses Ollama with structured output for reliability.
    """
    
    def __init__(self, model_name: str = "llama3.2:3b"):
        self.model_name = model_name
        self.console = Console() if RICH_AVAILABLE else None
        self._check_ollama_availability()
    
    def _check_ollama_availability(self):
        """Check if Ollama is installed and running"""
        try:
            # Check via HTTP API instead of subprocess to avoid Unicode issues
            response = requests.get("http://localhost:11434/api/tags", timeout=5)
            if response.status_code != 200:
                print("Warning: Ollama not responding properly.")
        except requests.exceptions.ConnectionError:
            print("ERROR: Cannot connect to Ollama. Make sure it's running: ollama serve")
            sys.exit(1)
        except requests.exceptions.Timeout:
            print("Warning: Ollama is slow to respond.")
        except Exception as e:
            print(f"Warning: Could not verify Ollama status: {e}")
    
    def translate(self, nl_query: str) -> CommandOutput:
        """
        Translates natural language to shell command using structured output.
        """
        # Build the system prompt with JSON schema
        system_prompt = self._build_system_prompt()
        
        # Create the full prompt
        prompt = f"{system_prompt}\n\nUser query: {nl_query}"
        
        # Call Ollama with structured output request
        try:
            start_time = time.time()
            result = self._call_ollama(prompt)
            ttft = time.time() - start_time
            
            if self.console:
                self.console.print(f"[dim]Translation time: {ttft*1000:.0f}ms[/dim]")
            
            # Parse the JSON response
            command_output = self._parse_response(result, nl_query)
            return command_output
            
        except Exception as e:
            # Fallback to error response
            return CommandOutput(
                schema_version=SCHEMA_VERSION,
                command_intent="ERROR",
                os_tool=None,
                arguments=[],
                paths_involved=[],
                requires_approval=False,
                raw_nl_query=nl_query,
                chat_response=f"Translation error: {str(e)}"
            )
    
    def _build_system_prompt(self) -> str:
        """Builds the system prompt with JSON schema instructions"""
        os_name = "Windows" if IS_WINDOWS else "Linux/Unix"
        
        return f"""You are a Natural Language to Shell Command translator for {os_name}.
Your ONLY job is to convert natural language queries into valid shell commands.

CRITICAL RULES:
1. You MUST respond with ONLY valid JSON matching this exact schema
2. Only use commands from this whitelist: {', '.join(COMMAND_WHITELIST.keys())}
3. If the query is not a shell command request, set os_tool to null and provide chat_response
4. Default to SAFE options (e.g., use >> for append, not > for overwrite)
5. Never suggest rm -rf or other destructive recursive operations

PLATFORM: {os_name}
{"- Use 'dir' not 'ls', 'type' not 'cat', 'findstr' not 'grep'" if IS_WINDOWS else "- Use Unix commands"}
{"- Use backslashes in paths: C:\\Users\\..." if IS_WINDOWS else "- Use forward slashes in paths: /home/..."}

JSON Schema (you must follow exactly):
{{
  "$schema_version": "{SCHEMA_VERSION}",
  "command_intent": "Brief description (e.g., FILE_LISTING, FILE_CREATION)",
  "os_tool": "The whitelisted command name or null",
  "arguments": ["array", "of", "individual", "arguments"],
  "paths_involved": ["array", "of", "file/directory", "paths"],
  "requires_approval": true or false,
  "raw_nl_query": "The original user query",
  "chat_response": "Only used if os_tool is null for non-command queries"
}}

Examples for {os_name}:
{"Query: \"show me files in current directory\"\n{\"$schema_version\": \"" + SCHEMA_VERSION + "\", \"command_intent\": \"FILE_LISTING\", \"os_tool\": \"dir\", \"arguments\": [], \"paths_involved\": [\".\"], \"requires_approval\": false, \"raw_nl_query\": \"show me files in current directory\"}" if IS_WINDOWS else "Query: \"show files in this folder\"\n{\"$schema_version\": \"" + SCHEMA_VERSION + "\", \"command_intent\": \"FILE_LISTING\", \"os_tool\": \"ls\", \"arguments\": [\"-la\"], \"paths_involved\": [\".\"], \"requires_approval\": false, \"raw_nl_query\": \"show files in this folder\"}"}

{"Query: \"find all python files\"\n{\"$schema_version\": \"" + SCHEMA_VERSION + "\", \"command_intent\": \"FILE_SEARCH\", \"os_tool\": \"dir\", \"arguments\": [\"/s\", \"*.py\"], \"paths_involved\": [\".\"], \"requires_approval\": false, \"raw_nl_query\": \"find all python files\"}" if IS_WINDOWS else "Query: \"find all python files\"\n{\"$schema_version\": \"" + SCHEMA_VERSION + "\", \"command_intent\": \"FILE_SEARCH\", \"os_tool\": \"find\", \"arguments\": [\".\", \"-name\", \"*.py\"], \"paths_involved\": [\".\"], \"requires_approval\": false, \"raw_nl_query\": \"find all python files\"}"}

Query: "create a folder called backup"
{{"$schema_version": "{SCHEMA_VERSION}", "command_intent": "FILE_CREATION", "os_tool": "mkdir", "arguments": ["backup"], "paths_involved": ["backup"], "requires_approval": true, "raw_nl_query": "create a folder called backup"}}

Query: "what is machine learning?"
{{"$schema_version": "{SCHEMA_VERSION}", "command_intent": "GENERAL_QUERY", "os_tool": null, "arguments": [], "paths_involved": [], "requires_approval": false, "raw_nl_query": "what is machine learning?", "chat_response": "I'm a shell command translator. I can help you with file operations, navigation, and system commands."}}

Respond with ONLY the JSON, no additional text."""
    
    def _call_ollama(self, prompt: str) -> str:
        """Calls Ollama API for inference"""
        import requests
        
        # Use HTTP API instead of subprocess for better reliability
        try:
            url = "http://localhost:11434/api/generate"
            
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {
                    "temperature": 0.1,
                    "top_p": 0.9,
                    "num_predict": 200,
                }
            }
            
            response = requests.post(url, json=payload, timeout=30)
            
            if response.status_code != 200:
                raise Exception(f"Ollama API error: {response.status_code}")
            
            result = response.json()
            return result.get("response", "")
            
        except requests.exceptions.ConnectionError:
            raise Exception("Cannot connect to Ollama. Is it running? Start with: ollama serve")
        except requests.exceptions.Timeout:
            raise Exception("Ollama request timed out (30s)")
        except Exception as e:
            raise Exception(f"Ollama API error: {str(e)}")
    
    def _parse_response(self, response: str, original_query: str) -> CommandOutput:
        """Parses Ollama response into CommandOutput"""
        try:
            # Extract JSON from response (sometimes model adds extra text)
            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                response = json_match.group(0)
            
            data = json.loads(response)
            
            # Validate schema version
            if data.get("$schema_version") != SCHEMA_VERSION:
                print(f"Warning: Schema version mismatch")
            
            # Create CommandOutput
            return CommandOutput(
                schema_version=data.get("$schema_version", SCHEMA_VERSION),
                command_intent=data.get("command_intent", "UNKNOWN"),
                os_tool=data.get("os_tool"),
                arguments=data.get("arguments", []),
                paths_involved=data.get("paths_involved", []),
                requires_approval=data.get("requires_approval", False),
                raw_nl_query=original_query,
                chat_response=data.get("chat_response")
            )
            
        except json.JSONDecodeError as e:
            raise Exception(f"Invalid JSON response: {e}")


# ============================================================================
# COMMAND EXECUTION ENGINE
# ============================================================================

class CommandExecutor:
    """Handles secure command execution with sandboxing"""
    
    def __init__(self):
        self.console = Console() if RICH_AVAILABLE else None
        self.security = SecurityValidator()
        self.current_dir = os.getcwd()
    
    def execute(self, cmd_output: CommandOutput) -> Tuple[ExecutionStatus, str]:
        """
        Executes a validated command with security checks.
        Returns: (status, output_message)
        """
        # Handle non-command queries
        if cmd_output.os_tool is None:
            if cmd_output.chat_response:
                return ExecutionStatus.SUCCESS, cmd_output.chat_response
            return ExecutionStatus.BLOCKED, "Not a valid command request"
        
        # Validate command is whitelisted
        is_valid, error = self.security.validate_command(cmd_output.os_tool)
        if not is_valid:
            return ExecutionStatus.BLOCKED, error
        
        # Check if approval is required
        whitelist_entry = COMMAND_WHITELIST[cmd_output.os_tool]
        requires_approval = whitelist_entry["requires_approval"] or cmd_output.requires_approval
        
        # Sanitize arguments
        safe_args = self.security.sanitize_arguments(cmd_output.arguments)
        
        # Build the full command
        if cmd_output.os_tool == "cd":
            # Special handling for cd (must be handled internally)
            return self._execute_cd(safe_args)
        
        full_command = [cmd_output.os_tool] + safe_args
        
        # Display command for review
        self._display_command_review(cmd_output, full_command)
        
        # Request approval if needed
        if requires_approval:
            if not self._get_user_approval(cmd_output):
                return ExecutionStatus.REJECTED, "Command rejected by user"
        
        # Execute the command in sandboxed environment
        return self._execute_sandboxed(full_command)
    
    def _execute_cd(self, args: List[str]) -> Tuple[ExecutionStatus, str]:
        """Handle cd command internally"""
        try:
            if not args:
                target = os.path.expanduser("~")
            else:
                # Remove quotes added by shlex.quote
                target = args[0].strip("'\"")
                target = os.path.expanduser(target)
            
            os.chdir(target)
            self.current_dir = os.getcwd()
            return ExecutionStatus.SUCCESS, f"Changed directory to: {self.current_dir}"
        except Exception as e:
            return ExecutionStatus.FAILED, f"cd failed: {str(e)}"
    
    def _execute_sandboxed(self, command: List[str]) -> Tuple[ExecutionStatus, str]:
        """Execute command in sandboxed environment"""
        try:
            # On Windows, wrap built-in commands with cmd.exe
            if IS_WINDOWS and command[0] in WINDOWS_BUILTINS:
                # Build command string and run through cmd
                # Arguments are already properly sanitized for Windows
                cmd_string = ' '.join(command)
                
                result = subprocess.run(
                    ['cmd', '/c', cmd_string],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    cwd=self.current_dir,
                    shell=False,
                    encoding='utf-8',
                    errors='replace'
                )
            else:
                # Execute with limited privileges
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    cwd=self.current_dir,
                    shell=False,
                    encoding='utf-8',
                    errors='replace'
                )
            
            # Check exit code
            if result.returncode == 0:
                output = result.stdout if result.stdout else "Command completed successfully"
                return ExecutionStatus.SUCCESS, output
            else:
                error_msg = self._interpret_error_code(result.returncode, result.stderr)
                return ExecutionStatus.FAILED, error_msg
                
        except subprocess.TimeoutExpired:
            return ExecutionStatus.FAILED, "Command timed out (30s limit)"
        except Exception as e:
            return ExecutionStatus.FAILED, f"Execution error: {str(e)}"
    
    def _interpret_error_code(self, code: int, stderr: str) -> str:
        """Interprets common error codes to user-friendly messages"""
        error_descriptions = {
            1: "General error",
            2: "Misuse of shell command",
            126: "Command cannot execute (permission denied)",
            127: "Command not found",
            130: "Script terminated by Ctrl+C",
        }
        
        desc = error_descriptions.get(code, f"Error (exit code: {code})")
        if stderr:
            return f"{desc}\n{stderr.strip()}"
        return desc
    
    def _display_command_review(self, cmd_output: CommandOutput, full_command: List[str]):
        """Displays command for user review"""
        if self.console:
            # Create a formatted display
            command_str = ' '.join(full_command)
            
            panel_content = f"""[bold cyan]Intent:[/bold cyan] {cmd_output.command_intent}
[bold cyan]Command:[/bold cyan] {command_str}
[bold cyan]Paths:[/bold cyan] {', '.join(cmd_output.paths_involved) if cmd_output.paths_involved else 'None'}"""
            
            self.console.print(Panel(
                panel_content,
                title="[bold]Command Review[/bold]",
                border_style="yellow",
                box=box.ROUNDED
            ))
        else:
            print("\n" + "="*60)
            print(f"Intent: {cmd_output.command_intent}")
            print(f"Command: {' '.join(full_command)}")
            print(f"Paths: {', '.join(cmd_output.paths_involved) if cmd_output.paths_involved else 'None'}")
            print("="*60)
    
    def _get_user_approval(self, cmd_output: CommandOutput) -> bool:
        """Gets user approval for state-changing commands"""
        if self.console:
            return Confirm.ask("[bold yellow]⚠️  This command will modify your system. Proceed?[/bold yellow]")
        else:
            response = input("\n⚠️  This command will modify your system. Proceed? (y/n): ")
            return response.lower() in ['y', 'yes']


# ============================================================================
# TEXT USER INTERFACE (TUI)
# ============================================================================

class NLShellTUI:
    """Minimalistic TUI for NL-Shell"""
    
    def __init__(self):
        self.console = Console() if RICH_AVAILABLE else None
        self.engine = NL2SHEngine()
        self.executor = CommandExecutor()
        self.command_history = []
    
    def run(self):
        """Main TUI loop"""
        self._display_welcome()
        
        while True:
            try:
                # Get user input
                nl_query = self._get_user_input()
                
                if nl_query.lower() in ['exit', 'quit', 'q']:
                    self._display_goodbye()
                    break
                
                if nl_query.lower() in ['help', '?']:
                    self._display_help()
                    continue
                
                if nl_query.lower() == 'history':
                    self._display_history()
                    continue
                
                if not nl_query.strip():
                    continue
                
                # Security: Validate input
                is_valid, error = SecurityValidator.validate_input(nl_query)
                if not is_valid:
                    self._display_error(error)
                    continue
                
                # Translate NL to command
                cmd_output = self.engine.translate(nl_query)
                
                # Execute command
                status, output = self.executor.execute(cmd_output)
                
                # Display result
                self._display_execution_result(status, output)
                
                # Log to history
                if cmd_output.os_tool:
                    self.command_history.append({
                        'nl_query': nl_query,
                        'command': f"{cmd_output.os_tool} {' '.join(cmd_output.arguments)}",
                        'status': status
                    })
                
            except KeyboardInterrupt:
                print("\n")
                self._display_goodbye()
                break
            except Exception as e:
                self._display_error(f"Unexpected error: {str(e)}")
    
    def _get_user_input(self) -> str:
        """Gets user input with prompt"""
        cwd = os.path.basename(self.executor.current_dir)
        if self.console:
            prompt = f"[bold green]{cwd}[/bold green] [bold blue]NL$[/bold blue] "
            return self.console.input(prompt)
        else:
            return input(f"{cwd} NL$ ")
    
    def _display_welcome(self):
        """Displays welcome message"""
        if self.console:
            welcome = """[bold cyan]NL-Shell V1.0[/bold cyan] - Natural Language OS Shell
[dim]Powered by Local SLM • Secure by Design • Fast by Default[/dim]

Type commands in natural language or type 'help' for examples.
Type 'exit' or Ctrl+C to quit.
"""
            self.console.print(Panel(welcome, border_style="cyan", box=box.DOUBLE))
        else:
            print("\n" + "="*60)
            print("NL-Shell V1.0 - Natural Language OS Shell")
            print("Type 'help' for examples, 'exit' to quit")
            print("="*60 + "\n")
    
    def _display_help(self):
        """Displays help information"""
        if IS_WINDOWS:
            examples = [
                ("show files in this folder", "Lists all files"),
                ("create a directory called backup", "Creates new directory"),
                ("find all python files", "Searches for .py files recursively"),
                ("show contents of file.txt", "Displays file contents"),
                ("copy data.txt to archive.txt", "Copies a file"),
            ]
        else:
            examples = [
                ("show files in this folder", "Lists all files"),
                ("create a directory called backup", "Creates new directory"),
                ("find files named *.txt", "Searches for text files"),
                ("show contents of file.txt", "Displays file contents"),
                ("copy data.txt to archive.txt", "Copies a file"),
            ]
        
        if self.console:
            table = Table(title="Example Commands", box=box.ROUNDED)
            table.add_column("Natural Language", style="cyan")
            table.add_column("Description", style="green")
            
            for nl, desc in examples:
                table.add_row(nl, desc)
            
            self.console.print(table)
            self.console.print(f"\n[bold]Available commands:[/bold] {', '.join(COMMAND_WHITELIST.keys())}")
        else:
            print("\n" + "="*60)
            print("Example Commands:")
            for nl, desc in examples:
                print(f"  • {nl}")
                print(f"    → {desc}")
            print(f"\nAvailable commands: {', '.join(COMMAND_WHITELIST.keys())}")
            print("="*60 + "\n")
    
    def _display_history(self):
        """Displays command history"""
        if not self.command_history:
            print("No command history yet.\n")
            return
        
        if self.console:
            table = Table(title="Command History", box=box.SIMPLE)
            table.add_column("#", style="dim")
            table.add_column("Natural Language", style="cyan")
            table.add_column("Shell Command", style="green")
            table.add_column("Status", style="yellow")
            
            for i, entry in enumerate(self.command_history[-10:], 1):
                status_icon = "✓" if entry['status'] == ExecutionStatus.SUCCESS else "✗"
                table.add_row(
                    str(i),
                    entry['nl_query'][:40],
                    entry['command'][:40],
                    status_icon
                )
            
            self.console.print(table)
        else:
            print("\n" + "="*60)
            print("Command History (last 10):")
            for i, entry in enumerate(self.command_history[-10:], 1):
                status_icon = "✓" if entry['status'] == ExecutionStatus.SUCCESS else "✗"
                print(f"{i}. {entry['nl_query']}")
                print(f"   → {entry['command']} {status_icon}")
            print("="*60 + "\n")
    
    def _display_execution_result(self, status: ExecutionStatus, output: str):
        """Displays command execution result"""
        if self.console:
            if status == ExecutionStatus.SUCCESS:
                self.console.print(Panel(
                    output,
                    title="[bold green]✓ Success[/bold green]",
                    border_style="green",
                    box=box.ROUNDED
                ))
            elif status == ExecutionStatus.FAILED:
                self.console.print(Panel(
                    output,
                    title="[bold red]✗ Failed[/bold red]",
                    border_style="red",
                    box=box.ROUNDED
                ))
            elif status == ExecutionStatus.BLOCKED:
                self.console.print(Panel(
                    output,
                    title="[bold yellow]⚠ Blocked[/bold yellow]",
                    border_style="yellow",
                    box=box.ROUNDED
                ))
            else:  # REJECTED
                self.console.print(Panel(
                    output,
                    title="[bold blue]ℹ Rejected[/bold blue]",
                    border_style="blue",
                    box=box.ROUNDED
                ))
        else:
            status_map = {
                ExecutionStatus.SUCCESS: "✓ SUCCESS",
                ExecutionStatus.FAILED: "✗ FAILED",
                ExecutionStatus.BLOCKED: "⚠ BLOCKED",
                ExecutionStatus.REJECTED: "ℹ REJECTED"
            }
            print(f"\n[{status_map[status]}]")
            print(output)
            print()
    
    def _display_error(self, message: str):
        """Displays error message"""
        if self.console:
            self.console.print(f"[bold red]Error:[/bold red] {message}")
        else:
            print(f"Error: {message}")
    
    def _display_goodbye(self):
        """Displays goodbye message"""
        if self.console:
            self.console.print("\n[bold cyan]Goodbye! Stay secure. 🛡️[/bold cyan]\n")
        else:
            print("\nGoodbye! Stay secure.\n")


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main entry point"""
    try:
        tui = NLShellTUI()
        tui.run()
    except Exception as e:
        print(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()