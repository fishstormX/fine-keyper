#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
npm ci
archive=$(npm pack --ignore-scripts --silent)
npm install --global "./$archive"
