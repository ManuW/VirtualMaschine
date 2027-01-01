//
//  VirtualMaschineApp.swift
//  VirtualMaschine
//

import SwiftUI

@main
struct VirtualMaschineApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var library = VMLibrary()

    init() {
        // A write to a socket or pipe whose peer exited must not kill the app and its VMs.
        signal(SIGPIPE, SIG_IGN)
    }

    var body: some Scene {
        WindowGroup {
            VMListView(library: library)
                .onAppear {
                    appDelegate.library = library
                }
                .task {
                    await library.terminateOrphanedQEMUProcesses()
                }
        }
        .defaultSize(width: 1000, height: 640)

        Settings {
            QEMUSettingsView()
        }
    }
}
