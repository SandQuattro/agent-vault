// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PvaultMenuBar",
    platforms: [
        .macOS(.v13),
    ],
    targets: [
        .executableTarget(
            name: "PvaultMenuBar",
            path: "Sources/PvaultMenuBar",
            exclude: [],
            resources: []
        ),
        .testTarget(
            name: "PvaultMenuBarTests",
            dependencies: ["PvaultMenuBar"],
            path: "Tests/PvaultMenuBarTests",
            resources: [
                .copy("Fixtures"),
            ]
        ),
    ]
)
