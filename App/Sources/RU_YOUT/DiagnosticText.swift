import Foundation

enum DiagnosticText {
    static func forClipboard(_ report: String) -> String {
        var lines: [String] = []
        for line in report.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: .newlines) {
            let visible = line.unicodeScalars.filter {
                $0.value == 9 || !CharacterSet.controlCharacters.contains($0)
            }
            let clean = String(String.UnicodeScalarView(visible))
                .replacingOccurrences(of: "[\\t\\p{Zs}]+", with: " ", options: .regularExpression)
                .trimmingCharacters(in: .whitespaces)
            if !clean.isEmpty || (lines.last.map { !$0.isEmpty } ?? false) {
                lines.append(clean)
            }
        }
        if lines.last == "" { lines.removeLast() }
        return lines.joined(separator: "\n")
    }
}
