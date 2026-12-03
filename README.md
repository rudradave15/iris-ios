# Iris

An iOS client for Meta glasses (Ray-Ban Meta, Oakley Meta). Iris is a port of
[Visor](https://github.com/macedonga/visor) by macedonga, the open-source Android client, and is licensed under
AGPL-3.0 like the original. Not affiliated with Meta or EssilorLuxottica.

## Status

Phase 1, step 1: **link test**. The app finds the glasses and opens the Bluetooth LE L2CAP channel that Visor's
protocol runs on. If that works on an iPhone, the rest of the port is possible.

## Getting the IPA

Every push to `main` runs `.github/workflows/build-ipa.yml` on a GitHub macOS runner. Download
`Iris-unsigned-ipa` from the run's Artifacts, unzip it, and sideload `Iris-unsigned.ipa` with Sideloadly or AltStore.

## Building locally (Mac)

    brew install xcodegen
    xcodegen generate
    open Iris.xcodeproj
