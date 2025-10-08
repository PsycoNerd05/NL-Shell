# NL-Shell
This project provides a BIG CHANGE on how we use the OS-Capabilities.
Many PC/System users find it difficult to control thier systems without proper knowledge about their OS, hence limiting their Usability, Creativity, and Productivity. Ofcourse we could use the internet or any AI to help deal with the task at hand, But why not Integrate a SLM in the OS itself.
The NL-Shell V1 is a Python program that will help us integrate the Ollama SLM (llama3.2:3b) to create a Shell-Like Environment where we can use Natural Language to perform tasks.
The V1 Provides Support for 21 Windows Only Commands.

Key Features:

Security-First Design
  Whitelisted commands only - Only 21 safe commands allowed in V1
  Input sanitization - Blocks dangerous patterns (rm -rf, command injection, etc.)
  Mandatory approval - Human-in-the-loop for destructive operations (cp, mv, rm)
  Argument escaping - All arguments properly escaped using shlex.quote
  Sandboxed execution - Commands run without shell interpretation

High Performance
  Local processing - Uses Ollama for near-zero latency
  Structured JSON output - Enforces reliable, parseable responses
  Sub-500ms target - Optimized for fast Time to First Token (TTFT)

Beautiful TUI
  Rich terminal interface - Colored panels, tables, and formatted output
  Command review - Shows translated command before execution
  Visual feedback - Clear success/failure indicators
  History tracking - Remembers your commands

Installation & Setup

  bash# 1. Install Ollama (required for local SLM)
  # Visit: https://ollama.ai
  
  # 2. Pull a small language model (3B recommended)
  ollama pull llama3.2:3b
  
  # 3. Install Python dependencies
  pip install rich
  
  # 4. Run NL-Shell
  python nl_shell.py

Usage Examples

  File operations
    NL$ show me all files including hidden ones
    NL$ create a directory called backup
    NL$ find all python files in current folder
    NL$ copy data.txt to archive.txt
  
  System information
    NL$ what processes are running
    NL$ show disk space
    NL$ what's my current directory
  
  Content review
    NL$ show contents of readme.txt
    NL$ search for "error" in logs

Architecture Highlights

  SecurityValidator - Input sanitization and validation layer
  NL2SHEngine - Ollama-powered translation with structured output
  CommandExecutor - Sandboxed execution with approval workflows
  NLShellTUI - Beautiful terminal interface with history

Security Features

Command whitelist (deny-by-default)
  Dangerous pattern blocking
  Argument sanitization
  Mandatory user approval for state-changing ops
  No shell interpretation (prevents injection)
  Version-controlled JSON schema
  Current directory isolation

V1 Command Whitelist
  Safe (no approval): ls, pwd, whoami, date, df, ps, cat, head, tail, grep, find, wc, cd
  Requires approval: mkdir, touch, cp, mv, rm, rmdir

  
