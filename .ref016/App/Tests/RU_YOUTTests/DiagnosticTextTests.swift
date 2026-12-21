import XCTest
@testable import RU_YOUT

final class DiagnosticTextTests: XCTestCase {
    func testNormalizesCopiedReport() {
        XCTAssertEqual(
            DiagnosticText.forClipboard(" \t\r\n  Стратегия:\t МТС\u{00A0} \r\n1. DNS: OK\r\n \r\n\t\r\n-- Вывод --\r\nдоступен\u{0000}\r\n"),
            "Стратегия: МТС\n1. DNS: OK\n\n-- Вывод --\nдоступен"
        )
    }

    func testWhitespaceOnlyBecomesEmpty() {
        XCTAssertEqual(DiagnosticText.forClipboard(" \t\r\n\u{200B}\n"), "")
    }
}
