// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
import SwiftUI

@main
struct IrisApp: App {
    @StateObject private var probe = GlassesProbe()

    var body: some Scene {
        WindowGroup {
            ProbeView().environmentObject(probe)
        }
    }
}
