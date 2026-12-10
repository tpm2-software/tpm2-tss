#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause

# Append compilation database entries for the fuzz-only sources under
# test/fuzz to compile_commands.json.
#
# The fuzz harnesses are compiled only by --with-fuzzing builds
# (Makefile-fuzz.am), so a plain "make compile_commands.json" does not cover
# them: tools that read the database without fuzzing flags -- the clang-tidy
# CI, clangd -- cannot resolve their includes and fail. This adds the same
# include paths the fuzzing build uses (FUZZ_CPPFLAGS and TESTS_CFLAGS) to the
# database without building the fuzz targets.

import glob
import json
import os

FLAGS = (" "
         "-DTEST_FUZZING"
         " -I."
         " -Isrc"
         " -Iinclude"
         " -Iinclude/tss2"
         " -Isrc/tss2-mu"
         " -Isrc/tss2-sys"
         " -Isrc/tss2-esys"
         " -Isrc/tss2-fapi"
         " -Itest/fuzz/tcti"
         " -Itest/integration"
         " -Itest/data")

def main():
    path = "compile_commands.json"
    try:
        with open(path, encoding="utf-8") as f:
            database = json.load(f)
    except FileNotFoundError:
        raise SystemExit(
            "compile_commands.json not found; run 'make compile_commands.json' first")

    directory = os.getcwd()
    sources = sorted(glob.glob(os.path.join("test", "fuzz", "*.c")))
    for source in sources:
        database.append({
            "directory": directory,
            "command": "clang -DHAVE_CONFIG_H {} -c {}".format(FLAGS, source),
            "file": source,
        })

    with open(path, "w", encoding="utf-8") as f:
        json.dump(database, f)

    print("Added {} test/fuzz entries to {}".format(len(sources), path))

if __name__ == "__main__":
    main()
