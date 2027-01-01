//
//  VZConfigurationBuilder.swift
//  VirtualMaschine
//

import Foundation
import Virtualization

nonisolated enum VMConfigurationBuilderError: LocalizedError {
    case invalidMachineIdentifier
    case missingDisk(String)
    case missingEFIVariableStore(String)
    case missingMedia(String)
    case missingSharedDirectory(String)
    case invalidMACAddress(String)
    case duplicateMACAddress(String)
    case invalidShareName(String)
    case vmnetdSocketNotFound(String)
    case vmnetdConnectionFailed(String, String)
    case vmnetdAttachFailed(String)
    case isolatedNetworkMissing
    case isolatedNetworkAttachFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidMachineIdentifier:
            return "The stored machine identifier is invalid."
        case .missingDisk(let path):
            return "The disk image could not be found at \(path)."
        case .missingEFIVariableStore(let path):
            return "The EFI variable store could not be found at \(path)."
        case .missingMedia(let path):
            return "The media file could not be found at \(path)."
        case .missingSharedDirectory(let path):
            return "The shared directory could not be found at \(path)."
        case .invalidMACAddress(let address):
            return "The MAC address \(address) is invalid."
        case .duplicateMACAddress(let address):
            return "The MAC address \(address) is assigned to more than one network interface."
        case .invalidShareName(let name):
            return "The shared directory name \(name) is invalid."
        case .vmnetdSocketNotFound(let path):
            return "The vmnetd control socket was not found at \(path). Start vmnetd first."
        case .vmnetdConnectionFailed(let path, let reason):
            return "Could not connect to vmnetd at \(path): \(reason)"
        case .vmnetdAttachFailed(let reason):
            return "vmnetd attach failed: \(reason)"
        case .isolatedNetworkMissing:
            return "The selected isolated network could not be found."
        case .isolatedNetworkAttachFailed(let reason):
            return "Isolated network attach failed: \(reason)"
        }
    }
}

/// Builds a `VZVirtualMachineConfiguration` from a persisted `VMConfiguration`.
@MainActor
enum VZConfigurationBuilder {
    static let shareTag = "share"

    /// `vmnetdHandles` (keyed by interface index, see `attachVMNetdInterfaces`) avoids blocking
    /// the main actor; missing ones are attached synchronously. `onIsolatedPort` reports every
    /// switch port created, so the caller can detach it when the machine stops.
    static func makeConfiguration(
        for configuration: VMConfiguration,
        directory: URL,
        consoleAttachment: VZSerialPortAttachment? = nil,
        vmnetdHandles: [Int: FileHandle] = [:],
        onIsolatedPort: (_ portID: UUID, _ networkID: UUID) -> Void = { _, _ in }
    ) throws -> VZVirtualMachineConfiguration {
        let directory = directory.standardizedFileURL
        let result = VZVirtualMachineConfiguration()

        result.cpuCount = configuration.cpuCount
        result.memorySize = configuration.memoryBytes

        let platform = VZGenericPlatformConfiguration()
        guard let machineIdentifier = VZGenericMachineIdentifier(dataRepresentation: configuration.machineIdentifier) else {
            throw VMConfigurationBuilderError.invalidMachineIdentifier
        }
        platform.machineIdentifier = machineIdentifier
        result.platform = platform

        result.bootLoader = try makeBootLoader(for: configuration, directory: directory)
        result.storageDevices = try makeStorageDevices(for: configuration, directory: directory)
        result.networkDevices = try makeNetworkDevices(
            for: configuration,
            vmnetdHandles: vmnetdHandles,
            onIsolatedPort: onIsolatedPort
        )
        result.graphicsDevices = try makeGraphicsDevices(for: configuration)
        result.audioDevices = makeAudioDevices(for: configuration)
        result.consoleDevices = makeConsoleDevices(for: configuration, attachment: consoleAttachment)
        result.serialPorts = try makeSerialPorts(for: configuration, directory: directory)
        result.usbControllers = makeUSBControllers(for: configuration)
        result.directorySharingDevices = try makeDirectorySharingDevices(for: configuration)
        result.socketDevices = makeSocketDevices(for: configuration)
        result.keyboards = makeKeyboards(for: configuration)
        result.pointingDevices = makePointingDevices(for: configuration)
        result.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        result.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

        try result.validate()
        return result
    }

    private static func makeBootLoader(for configuration: VMConfiguration, directory: URL) throws -> VZEFIBootLoader {
        let storeURL = directory.appending(path: "efi-vars.bin")
        guard FileManager.default.fileExists(atPath: storeURL.path) else {
            throw VMConfigurationBuilderError.missingEFIVariableStore(storeURL.path)
        }

        let bootLoader = VZEFIBootLoader()
        bootLoader.variableStore = VZEFIVariableStore(url: storeURL)
        return bootLoader
    }

    private static func makeStorageDevices(for configuration: VMConfiguration, directory: URL) throws -> [VZStorageDeviceConfiguration] {
        let diskURL = directory.appending(path: "disk.img")
        guard FileManager.default.fileExists(atPath: diskURL.path) else {
            throw VMConfigurationBuilderError.missingDisk(diskURL.path)
        }

        var devices: [VZStorageDeviceConfiguration] = []
        let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: diskURL, readOnly: false)
        let disk = VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)
        disk.blockDeviceIdentifier = "disk0"
        devices.append(disk)

        for media in configuration.media {
            guard FileManager.default.fileExists(atPath: media.path) else {
                throw VMConfigurationBuilderError.missingMedia(media.path)
            }
            let attachment = try VZDiskImageStorageDeviceAttachment(url: media.url, readOnly: media.isReadOnly)
            devices.append(VZVirtioBlockDeviceConfiguration(attachment: attachment))
        }

        return devices
    }

    /// Attaches all vmnetd interfaces off the main actor.
    static func attachVMNetdInterfaces(for configuration: VMConfiguration) async throws -> [Int: FileHandle] {
        var paths: [Int: String] = [:]
        for (index, settings) in configuration.networks.enumerated() where settings.mode.usesVMNetd {
            paths[index] = settings.resolvedVMNetdControlSocketPath
        }
        return try await VMNetdClient.attach(controlSocketPaths: paths, vmName: configuration.name)
    }

    private static func makeNetworkDevices(
        for configuration: VMConfiguration,
        vmnetdHandles: [Int: FileHandle],
        onIsolatedPort: (_ portID: UUID, _ networkID: UUID) -> Void
    ) throws -> [VZNetworkDeviceConfiguration] {
        var devices: [VZNetworkDeviceConfiguration] = []
        var usedMACAddresses: Set<String> = []

        for (index, settings) in configuration.networks.enumerated() {
            guard let macAddress = VZMACAddress(string: settings.macAddress) else {
                throw VMConfigurationBuilderError.invalidMACAddress(settings.macAddress)
            }

            let normalizedMAC = macAddress.string.lowercased()
            guard usedMACAddresses.insert(normalizedMAC).inserted else {
                throw VMConfigurationBuilderError.duplicateMACAddress(settings.macAddress)
            }

            let device = VZVirtioNetworkDeviceConfiguration()
            device.macAddress = macAddress

            switch settings.mode {
            case .nat:
                device.attachment = VZNATNetworkDeviceAttachment()
            case .hostOnly, .shared, .bridged:
                let handle = try vmnetdHandles[index] ?? FileHandle(
                    fileDescriptor: VMNetdClient.attach(
                        controlSocketPath: settings.resolvedVMNetdControlSocketPath,
                        vmName: configuration.name
                    ),
                    closeOnDealloc: true
                )
                device.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: handle)
            case .isolated:
                guard let networkID = settings.isolatedNetworkID else {
                    throw VMConfigurationBuilderError.isolatedNetworkMissing
                }
                do {
                    let port = try IsolatedNetworkManager.shared.runtime(for: networkID).makeVZFileHandle()
                    onIsolatedPort(port.portID, networkID)
                    device.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: port.handle)
                } catch {
                    throw VMConfigurationBuilderError.isolatedNetworkAttachFailed(error.localizedDescription)
                }
            }

            devices.append(device)
        }

        return devices
    }

    private static func makeGraphicsDevices(for configuration: VMConfiguration) throws -> [VZGraphicsDeviceConfiguration] {
        let settings = configuration.graphics
        guard settings.isEnabled else { return [] }

        let scanout = VZVirtioGraphicsScanoutConfiguration(
            widthInPixels: settings.widthInPixels,
            heightInPixels: settings.heightInPixels
        )
        let graphics = VZVirtioGraphicsDeviceConfiguration()
        graphics.scanouts = [scanout]
        return [graphics]
    }

    private static func makeAudioDevices(for configuration: VMConfiguration) -> [VZAudioDeviceConfiguration] {
        let settings = configuration.audio
        var streams: [VZVirtioSoundDeviceStreamConfiguration] = []

        if settings.outputEnabled {
            let output = VZVirtioSoundDeviceOutputStreamConfiguration()
            output.sink = VZHostAudioOutputStreamSink()
            streams.append(output)
        }

        if settings.inputEnabled {
            let input = VZVirtioSoundDeviceInputStreamConfiguration()
            input.source = VZHostAudioInputStreamSource()
            streams.append(input)
        }

        guard !streams.isEmpty else { return [] }

        let audio = VZVirtioSoundDeviceConfiguration()
        audio.streams = streams
        return [audio]
    }

    private static func makeConsoleDevices(
        for configuration: VMConfiguration,
        attachment: VZSerialPortAttachment?
    ) -> [VZConsoleDeviceConfiguration] {
        guard configuration.console.isEnabled else { return [] }

        let console = VZVirtioConsoleDeviceConfiguration()
        let port = VZVirtioConsolePortConfiguration()
        port.isConsole = true
        port.attachment = attachment
        console.ports[0] = port
        return [console]
    }

    private static func makeSerialPorts(for configuration: VMConfiguration, directory: URL) throws -> [VZSerialPortConfiguration] {
        guard configuration.serial.isEnabled else { return [] }

        let logURL = directory.appending(path: "console.log")
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil)
        }

        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = try VZFileSerialPortAttachment(url: logURL, append: true)
        return [serial]
    }

    private static func makeUSBControllers(for configuration: VMConfiguration) -> [VZUSBControllerConfiguration] {
        guard configuration.usb.xhciEnabled else { return [] }
        return [VZXHCIControllerConfiguration()]
    }

    private static func makeDirectorySharingDevices(for configuration: VMConfiguration) throws -> [VZDirectorySharingDeviceConfiguration] {
        guard !configuration.shares.isEmpty else { return [] }

        var directories: [String: VZSharedDirectory] = [:]
        for share in configuration.shares {
            guard FileManager.default.fileExists(atPath: share.path) else {
                throw VMConfigurationBuilderError.missingSharedDirectory(share.path)
            }
            do {
                try VZMultipleDirectoryShare.validateName(share.name)
            } catch {
                throw VMConfigurationBuilderError.invalidShareName(share.name)
            }
            directories[share.name] = VZSharedDirectory(url: share.url, readOnly: share.isReadOnly)
        }

        let device = VZVirtioFileSystemDeviceConfiguration(tag: shareTag)
        device.share = VZMultipleDirectoryShare(directories: directories)
        return [device]
    }

    private static func makeSocketDevices(for configuration: VMConfiguration) -> [VZSocketDeviceConfiguration] {
        guard configuration.socketDevice.isEnabled else { return [] }
        return [VZVirtioSocketDeviceConfiguration()]
    }

    private static func makeKeyboards(for configuration: VMConfiguration) -> [VZKeyboardConfiguration] {
        guard configuration.input.keyboardEnabled else { return [] }
        return [VZUSBKeyboardConfiguration()]
    }

    private static func makePointingDevices(for configuration: VMConfiguration) -> [VZPointingDeviceConfiguration] {
        guard configuration.input.pointingDeviceEnabled else { return [] }
        return [VZUSBScreenCoordinatePointingDeviceConfiguration()]
    }
}
