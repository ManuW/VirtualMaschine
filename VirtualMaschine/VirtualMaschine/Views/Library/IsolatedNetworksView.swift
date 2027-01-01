//
//  IsolatedNetworksView.swift
//  VirtualMaschine
//

import SwiftUI
import Combine

struct IsolatedNetworksView: View {
    let library: VMLibrary
    @Environment(\.dismiss) private var dismiss

    @State private var selectedID: UUID?
    @State private var draft: IsolatedNetworkConfiguration?
    @State private var errorMessage: String?
    @State private var statusMessage: String?
    @State private var status: IsolatedNetworkRuntime.Status = .init(portCount: 0, dhcpV4Leases: [], dhcpV6Leases: [])
    private let statusTimer = Timer.publish(every: 2, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationSplitView {
            List(library.isolatedNetworks, selection: $selectedID) { network in
                VStack(alignment: .leading, spacing: 2) {
                    Text(network.name)
                    Text(network.dhcpV4Enabled ? "DHCPv4: \(network.dhcpV4RangeStart)–\(network.dhcpV4RangeEnd)" : "DHCPv4 off (static IP)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .tag(network.id)
            }
            .navigationTitle("Isolated Networks")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        do {
                            let network = try library.createIsolatedNetwork(name: nextDefaultName())
                            selectedID = network.id
                            draft = network
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    } label: {
                        Label("Add Network", systemImage: "plus")
                    }
                }
                ToolbarItem(placement: .destructiveAction) {
                    Button(role: .destructive) {
                        guard let selectedID else { return }
                        do {
                            try library.deleteIsolatedNetwork(id: selectedID)
                            self.selectedID = library.isolatedNetworks.first?.id
                            draft = library.isolatedNetworks.first
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    } label: {
                        Label("Delete Network", systemImage: "trash")
                    }
                    .disabled(selectedID == nil)
                }
            }
        } detail: {
            if draft != nil {
                Form {
                    Section("Network") {
                        TextField("Name", text: binding(for: \.name))
                        Text("Isolated L2 segment. No host access, no vmnet, no NAT.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Section("Status") {
                        LabeledContent("Attached ports", value: "\(status.portCount)")
                        LabeledContent("DHCPv4 leases", value: "\(status.dhcpV4Leases.count)")
                        LabeledContent("DHCPv6 leases", value: "\(status.dhcpV6Leases.count)")
                        if !status.dhcpV4Leases.isEmpty {
                            ForEach(status.dhcpV4Leases, id: \.mac) { lease in
                                Text("v4  \(Self.ipv4String(lease.ip))  \(lease.mac)\(lease.hostname.map { " (\($0))" } ?? "")")
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                        if !status.dhcpV6Leases.isEmpty {
                            ForEach(status.dhcpV6Leases, id: \.duid) { lease in
                                Text("v6  \(lease.ip)  \(lease.duid)")
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    Section("DHCPv4") {
                        Toggle("Enable DHCPv4", isOn: binding(for: \.dhcpV4Enabled))
                        TextField("Subnet", text: binding(for: \.dhcpV4Subnet))
                        TextField("Mask", text: binding(for: \.dhcpV4Mask))
                        TextField("Range start", text: binding(for: \.dhcpV4RangeStart))
                        TextField("Range end", text: binding(for: \.dhcpV4RangeEnd))
                        TextField("Gateway (optional)", text: optionalBinding(for: \.dhcpV4Gateway))
                        TextField("Lease seconds", value: binding(for: \.dhcpV4LeaseSeconds), format: .number)
                    }

                    Section("DHCPv6 / RA") {
                        Toggle("Enable DHCPv6", isOn: binding(for: \.dhcpV6Enabled))
                        Toggle("Enable Router Advertisements", isOn: binding(for: \.raEnabled))
                        TextField("IPv6 prefix", text: binding(for: \.dhcpV6Prefix))
                        TextField("Prefix length", value: binding(for: \.dhcpV6PrefixLength), format: .number)
                        Text("No DNS/router by default (isolated network).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Section {
                        HStack {
                            Button("Save") {
                                saveDraft()
                            }
                            .keyboardShortcut(.defaultAction)
                            if let statusMessage {
                                Text(statusMessage)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .padding()
                .navigationTitle("Network Settings")
            } else {
                ContentUnavailableView(
                    "No Isolated Network",
                    systemImage: "network",
                    description: Text("Create an isolated virtual network for pentest labs.")
                )
            }
        }
        .frame(minWidth: 760, minHeight: 460)
        .onAppear {
            selectedID = library.isolatedNetworks.first?.id
            draft = library.isolatedNetworks.first
            refreshStatus()
        }
        .onChange(of: selectedID) { _, newValue in
            draft = library.isolatedNetworks.first(where: { $0.id == newValue })
            statusMessage = nil
            refreshStatus()
        }
        .onReceive(statusTimer) { _ in
            refreshStatus()
        }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Close") { dismiss() }
            }
        }
        .alert(
            "Error",
            isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func binding<T>(for keyPath: WritableKeyPath<IsolatedNetworkConfiguration, T>) -> Binding<T> {
        Binding(
            get: { draft![keyPath: keyPath] },
            set: { draft?[keyPath: keyPath] = $0 }
        )
    }

    private func optionalBinding(for keyPath: WritableKeyPath<IsolatedNetworkConfiguration, String?>) -> Binding<String> {
        Binding(
            get: { draft?[keyPath: keyPath] ?? "" },
            set: { draft?[keyPath: keyPath] = $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
        )
    }

    private func saveDraft() {
        guard let draft else { return }
        do {
            try library.saveIsolatedNetwork(draft)
            selectedID = draft.id
            self.draft = library.isolatedNetworks.first(where: { $0.id == draft.id })
            statusMessage = "Saved"
            refreshStatus()
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(1.5))
                if statusMessage == "Saved" { statusMessage = nil }
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func refreshStatus() {
        guard let id = draft?.id ?? selectedID else {
            status = .init(portCount: 0, dhcpV4Leases: [], dhcpV6Leases: [])
            return
        }
        status = IsolatedNetworkManager.shared.status(for: id)
    }

    private func nextDefaultName() -> String {
        let base = "pentest-lab"
        let existing = Set(library.isolatedNetworks.map(\.name))
        if !existing.contains(base) { return base }
        var i = 2
        while existing.contains("\(base)-\(i)") { i += 1 }
        return "\(base)-\(i)"
    }

    private static func ipv4String(_ value: UInt32) -> String {
        "\( (value >> 24) & 0xff ).\( (value >> 16) & 0xff ).\( (value >> 8) & 0xff ).\( value & 0xff )"
    }
}
