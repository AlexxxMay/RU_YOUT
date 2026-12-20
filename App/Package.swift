// swift-tools-version:5.5
import PackageDescription

let package = Package(
    name: "RU_YOUT",
    platforms: [
        .macOS(.v11)
    ],
    targets: [
        .executableTarget(
            name: "RU_YOUT",
            path: "Sources/RU_YOUT"
        ),
        .testTarget(name: "RU_YOUTTests", dependencies: ["RU_YOUT"])
    ]
)
