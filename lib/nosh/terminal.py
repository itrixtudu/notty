"""Keep the calling terminal separate from Nosh's startup terminal settings."""

import os


def caller_term(environment=None):
    environment = os.environ if environment is None else environment
    return environment.get('NOSH_CALLER_TERM', environment.get('TERM'))


def terminal_environment(environment=None, *, bootstrap=False):
    """Return per-session overrides; None means the variable must be absent."""
    term = caller_term(environment)
    return {'TERM': 'xterm-256color' if bootstrap and term == 'xterm-kitty' else term,
            'NOSH_CALLER_TERM': term}


# Bash supplies a local TERM=dumb when TERM was absent from its environment.
# Check the export attribute so that startup does not export that default.
SHELL_TERMINAL_CAPTURE = (
    '_nosh_caller_term_set=; _nosh_caller_term=; '
    'if [[ ${NOSH_CALLER_TERM+x} ]]; then '
    '_nosh_caller_term=$NOSH_CALLER_TERM; _nosh_caller_term_set=1; '
    'elif [[ ${TERM@a} == *x* ]]; then '
    '_nosh_caller_term=$TERM; _nosh_caller_term_set=1; fi; '
    'if [[ $_nosh_caller_term == xterm-kitty ]]; then export TERM=xterm-256color; fi; '
)

SHELL_TERMINAL_RESTORE = (
    'if [[ $_nosh_caller_term_set ]]; then export TERM="$_nosh_caller_term"; '
    'else unset TERM; fi; '
    'unset _nosh_caller_term _nosh_caller_term_set NOSH_CALLER_TERM; '
)


def session_command(command, source, *, definitions=""):
    if source != 'personal' and not definitions and not command:
        return list(command)
    mode = 'personal' if source == 'personal' else (
        'shell' if not command or list(command) == ['/bin/bash'] else 'command')
    # This session-only rc is passed through a descriptor, never installed into
    # the user's .bashrc. Nested shells cannot rerun the startup command.
    rc = (SHELL_TERMINAL_CAPTURE + '\n'
          'if [[ -r "$HOME/.bashrc" ]]; then source "$HOME/.bashrc"; fi\n'
          + SHELL_TERMINAL_RESTORE + '\n'
          'export PATH="$HOME/node_modules/.bin:$HOME/.local/bin:$PATH"\n'
          + definitions + '\n')
    if mode == 'personal':
        rc += ('"$@"\n'
               '_nosh_startup_status=$?\n'
               'if (( _nosh_startup_status != 0 )); then '
               'printf "nosh: startup command exited %s\\n" "$_nosh_startup_status" >&2; fi\n'
               'unset _nosh_startup_status\n'
               'set --\n')
    return ['/bin/bash', '-c',
            'nosh_session_rc="$1"; nosh_session_mode="$2"; shift 2; '
            'if [[ -t 0 && -t 1 ]]; then '
            'case "$nosh_session_mode" in '
            'personal) exec /bin/bash --rcfile <(printf "%s\\n" "$nosh_session_rc") -is -- "$@";; '
            'shell) exec /bin/bash --rcfile <(printf "%s\\n" "$nosh_session_rc") -i;; '
            'command) exec /bin/bash --rcfile <(printf "%s\\n" "$nosh_session_rc") '
            '-ic \'exec "$@"\' nosh-project-command "$@";; '
            'esac; fi; '
            # Piped/automation commands retain their non-interactive behavior.
            + SHELL_TERMINAL_CAPTURE + SHELL_TERMINAL_RESTORE +
            'export PATH="$HOME/node_modules/.bin:$HOME/.local/bin:$PATH"; '
            'if [[ "$nosh_session_mode" == shell ]]; then exec /bin/bash; fi; '
            'if [[ "$nosh_session_mode" == command ]]; then exec "$@"; fi; '
            '"$@"; result=$?; '
            'if [ "$result" -ne 0 ]; then printf "nosh: startup command exited %s\\n" "$result" >&2; fi; '
            'exec /bin/bash', 'nosh-default-command', rc, mode, *command]


if __name__ == '__main__':
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shell-json', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(session_command(['/bin/bash'], 'shell override')))
