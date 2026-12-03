# Visor for iOS

An iOS port of [Visor](https://github.com/macedonga/visor) by macedonga, the open-source client for Meta glasses.
Licensed under AGPL-3.0, same as the original. Not affiliated with Meta or EssilorLuxottica.

## Status

Phase 1, step 1: **link test**. The app finds the glasses and opens the Bluetooth LE L2CAP channel that Visor's
protocol runs on. If that works on an iPhone, the rest of the port is possible.

## Getting the IPA

Every push to `main` runs `.github/workflows/build-ipa.yml` on a GitHub macOS runner. Download
`Visor-unsigned-ipa` from the run's Artifacts, unzip it, and sideload `Visor-unsigned.ipa` with Sideloadly or AltStore.

## Building locally (Mac)

    brew install xcodegen
    xcodegen generate
    open Visor.xcodeproj
