"""Shell completion scripts. ``osint completions zsh >> ~/.zshrc`` etc."""
from __future__ import annotations

_COMMANDS = ("investigate ioc scan sniff intel plugins workflow archive search "
             "report serve menu completions version help")

_BASH = f"""# osint bash completion — eval "$(osint completions bash)"
_osint_complete() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "{_COMMANDS}" -- "$cur") )
        return
    fi
    case "$prev" in
        workflow) COMPREPLY=( $(compgen -W "run show templates" -- "$cur") );;
        plugins)  COMPREPLY=( $(compgen -W "list info" -- "$cur") );;
        completions) COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") );;
        -f|--format) COMPREPLY=( $(compgen -W "table json md html csv" -- "$cur") );;
    esac
}}
complete -F _osint_complete osint
"""

_ZSH = f"""# osint zsh completion — eval "$(osint completions zsh)"
_osint() {{
    local -a cmds
    cmds=({_COMMANDS})
    if (( CURRENT == 2 )); then
        compadd -- $cmds
        return
    fi
    case "$words[2]" in
        workflow) compadd -- run show templates;;
        plugins)  compadd -- list info;;
        completions) compadd -- bash zsh fish;;
    esac
}}
compdef _osint osint
"""

_FISH = f"""# osint fish completion — osint completions fish > ~/.config/fish/completions/osint.fish
complete -c osint -f
complete -c osint -n "__fish_use_subcommand" -a "{_COMMANDS}"
complete -c osint -n "__fish_seen_subcommand_from workflow" -a "run show templates"
complete -c osint -n "__fish_seen_subcommand_from plugins" -a "list info"
"""


def completion_script(shell: str) -> str:
    return {"bash": _BASH, "zsh": _ZSH, "fish": _FISH}[shell]
