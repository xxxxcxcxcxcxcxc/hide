# Local MaxMind DB reader

The vendored C implementation is libmaxminddb 1.13.3 from
https://github.com/maxmind/libmaxminddb/releases/tag/1.13.3.
It is Apache-2.0 licensed. LICENSE and NOTICE are retained.
The macOS configuration header selects the platform's native 128-bit integer.
HideGeo.c exposes a narrow numeric-address lookup without network resolution.
