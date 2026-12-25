#!/bin/bash

CORE=$1

sudo taskset -c "$CORE" chrt -f 99 ./build/benchmark-aes data.txt 10