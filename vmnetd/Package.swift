// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "vmnetd",
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "vmnetd", targets: ["vmnetd"]),
        .executable(name: "vmnetctl", targets: ["vmnetctl"]),
    ],
    targets: [
        .target(
            name: "CVMNet",
            path: "Sources/CVMNet",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedFramework("vmnet"),
            ]
        ),
        .target(
            name: "VMNetCore",
            dependencies: ["CVMNet"],
            linkerSettings: [
                .linkedFramework("vmnet"),
            ]
        ),
        .executableTarget(
            name: "vmnetd",
            dependencies: ["VMNetCore", "CVMNet"],
            linkerSettings: [
                .linkedFramework("vmnet"),
            ]
        ),
        .executableTarget(
            name: "vmnetctl",
            dependencies: ["VMNetCore"]
        ),
        .testTarget(
            name: "VMNetCoreTests",
            dependencies: ["VMNetCore"]
        ),
    ]
)
