# Read shell-local settings. The capture helper inherits the exported environment.
caushell_first_bash_scalar() (
    if ! caushell_declaration=$(builtin declare -p "$1" 2>/dev/null); then
        builtin printf 'absent\0\0'
    elif [[ $caushell_declaration =~ ^declare\ -[^\ ]*[aAn][^\ ]*\  ]]; then
        builtin printf 'unknown\0\0'
    elif [[ $caushell_declaration == *=* ]]; then
        builtin printf 'present\0%s\0' "${!1}"
    else
        builtin printf 'absent\0\0'
    fi
)

{
    builtin printf '%s\0' "$$"
    if [[ $- == *f* ]]; then builtin printf '1\0'; else builtin printf '0\0'; fi
    for caushell_option in nullglob failglob dotglob nocaseglob globstar extglob globskipdots; do
        case "$(builtin shopt -p "$caushell_option" 2>/dev/null)" in
            'shopt -s '*) builtin printf '1\0' ;;
            'shopt -u '*) builtin printf '0\0' ;;
            *) builtin printf '?\0' ;;
        esac
    done
    for caushell_name in PATH HOME TMPDIR IFS GLOBIGNORE LANG LC_ALL LC_COLLATE LC_CTYPE; do
        caushell_first_bash_scalar "$caushell_name"
    done
    caushell_git=
    if [[ $(builtin type -t git) == file ]]; then
        caushell_git=$(builtin command -v git)
    fi
    builtin printf 'git\0%s\0' "$caushell_git"
} | "$1" CaptureFirstBash "$2" "$3" "$4" "$5"
