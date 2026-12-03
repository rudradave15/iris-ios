// swift-tools-version:5.9
// IrisCore: the glasses protocol, ported from Visor's core modules (github.com/macedonga/visor). AGPL-3.0.
import PackageDescription

let package = Package(
    name: "IrisCore",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [.library(name: "IrisCore", targets: ["IrisCore"])],
    targets: [
        .target(name: "IrisCore", resources: [.copy("Resources/bloks/functions.txt")]),
        .testTarget(name: "IrisCoreTests", dependencies: ["IrisCore"], resources: [.copy("vectors.json")]),
    ]
)
