#!/bin/zsh
# Compatibility with existing development launch commands.
exec "${0:A:h}/build-app.sh" "$@"
