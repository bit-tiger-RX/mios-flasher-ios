import XCTest
import Foundation
@testable import MiOSFlasherCore

/// In-memory stand-in for the dashboard theme service (MTH1, port 16869).
final class FakeRpcChannel: RpcChannel {
    let label: String
    var maxThemeBytes = 1_048_576
    var activeSlot = 3
    var installedSlot = -1
    var assignedSlot = 3
    var catalogSeq: UInt32 = 77
    var commitStatus: Int = 0
    var lastDataOffset = 0
    var lastDataLength = 0
    var uploadedBytes = [UInt8]()
    var calls: [UInt8] = []
    var lastRequestSlot = -1
    var lastRequestOffset = 0
    var lastRequestPayload = [UInt8]()

    init(label: String = "TCP 16869") {
        self.label = label
    }

    /// Builds the fixed 24-byte MTH1 response header, then appends `body`.
    private func response(op: UInt8, slot: Int, status: Int, reqId: UInt32, offset: Int, length: Int, crc: UInt32, body: [UInt8]) -> [UInt8] {
        var out = LE.u32(Int(MthClient.magic))
        out.append(1)
        out.append(op | 0x80)
        out.append(UInt8(slot & 0xFF))
        out.append(UInt8(status & 0xFF))
        out.append(contentsOf: LE.u32(Int(reqId)))
        out.append(contentsOf: LE.u32(offset))
        out.append(contentsOf: LE.u32(length))
        out.append(contentsOf: LE.u32(Int(crc)))
        out.append(contentsOf: body)
        return out
    }

    func exchange(_ packet: [UInt8], timeout: TimeInterval) throws -> [UInt8] {
        let op = packet[5]
        calls.append(op)
        let reqId = packet.u32le(at: 8)
        let slot = Int(packet[6])
        let offset = Int(packet.i32le(at: 12))
        let length = Int(packet.i32le(at: 16))
        let payload = packet.count > 24 ? Array(packet[24...]) : []
        lastRequestSlot = slot
        lastRequestOffset = offset
        lastRequestPayload = payload

        switch MthClient.Op(rawValue: op) {
        case .hello:
            return response(op: op, slot: 0, status: 0, reqId: reqId, offset: maxThemeBytes, length: 1, crc: 0, body: [])
        case .list:
            var slots = [UInt8](repeating: 0, count: 512)
            for index in 0..<8 {
                let base = index * 64
                let used = index == assignedSlot
                slots[base] = used ? 1 : 0
                if used {
                    let size = LE.u32(uploadedBytes.count)
                    for i in 0..<4 { slots[base + 4 + i] = size[i] }
                    let crc = LE.u32(Int(CRC32.checksum(uploadedBytes)))
                    for i in 0..<4 { slots[base + 8 + i] = crc[i] }
                    let slug = [UInt8]("eva_system01".utf8)
                    for i in 0..<slug.count { slots[base + 12 + i] = slug[i] }
                    let title = [UInt8]("EVA 战术蜂窝".utf8)
                    for i in 0..<title.count { slots[base + 32 + i] = title[i] }
                }
            }
            return response(op: op, slot: activeSlot, status: 0, reqId: reqId,
                            offset: 0, length: 512, crc: catalogSeq, body: slots)
        case .begin:
            return response(op: op, slot: assignedSlot, status: 0, reqId: reqId, offset: 0, length: 0, crc: 0, body: [])
        case .data:
            if dataStatus != 0 {
                return response(op: op, slot: assignedSlot, status: dataStatus, reqId: reqId, offset: offset, length: 0, crc: 0, body: [])
            }
            lastDataOffset = offset
            lastDataLength = length
            uploadedBytes.append(contentsOf: payload)
            return response(op: op, slot: assignedSlot, status: 0, reqId: reqId,
                            offset: offset + length, length: 0, crc: 0, body: [])
        case .commit:
            if commitStatus != 0 {
                return response(op: op, slot: assignedSlot, status: commitStatus, reqId: reqId, offset: 0, length: 0, crc: 0, body: [])
            }
            installedSlot = slot
            activeSlot = slot
            return response(op: op, slot: activeSlot, status: 0, reqId: reqId, offset: installedSlot, length: 0, crc: 0, body: [])
        case .select:
            activeSlot = slot
            return response(op: op, slot: slot, status: 0, reqId: reqId, offset: 0, length: 0, crc: catalogSeq, body: [])
        case .fsStat:
            var body = [UInt8](repeating: 0, count: 24)
            Self.writeU32(2_000_000, to: &body, at: 0)
            Self.writeU32(1_200_000, to: &body, at: 4)
            Self.writeU32(800_000, to: &body, at: 8)
            Self.writeU32(200_000, to: &body, at: 12)
            Self.writeU32(12_000, to: &body, at: 16)
            body[20] = 4
            body[21] = 0
            body[22] = 3
            body[23] = 2
            return response(op: op, slot: slot == 1 ? 2 : 0, status: 0, reqId: reqId,
                            offset: slot == 1 ? 12_000 : 0, length: 24, crc: 0, body: body)
        case .fsList:
            var body = [UInt8](repeating: 0, count: 72)
            Self.writeU32(4096, to: &body, at: 0)
            let directoryPath = String(decoding: payload.dropLast(), as: UTF8.self)
            body[4] = directoryPath == "/data" ? 1 : 0
            body[5] = directoryPath == "/data" ? 3 : 2
            let name = Array((directoryPath == "/data" ? "mios" : "orphan.ntm").utf8)
            body.replaceSubrange(8..<(8 + name.count), with: name)
            return response(op: op, slot: 0, status: 0, reqId: reqId,
                            offset: 1, length: 72, crc: 0, body: body)
        case .rangeGet, .rangeSet:
            var body = [UInt8](repeating: 0, count: 32)
            Self.writeU16(op == MthClient.Op.rangeSet.rawValue ? offset : 570, to: &body, at: 0)
            body[2] = 2
            body[3] = 0x1E
            Self.writeU16(4600, to: &body, at: 4)
            Self.writeU16(570, to: &body, at: 6)
            Self.writeU16(4200, to: &body, at: 8)
            Self.writeU16(2500, to: &body, at: 10)
            Self.writeU16(2600, to: &body, at: 12)
            Self.writeU16(2700, to: &body, at: 14)
            Self.writeU16(1200, to: &body, at: 16)
            Self.writeU16(UInt16(bitPattern: Int16(-5)), to: &body, at: 18)
            Self.writeU32(1234, to: &body, at: 20)
            Self.writeU16(5200, to: &body, at: 24)
            body[26] = 20
            body[27] = 65
            Self.writeU32(8, to: &body, at: 28)
            return response(op: op, slot: 0, status: 0, reqId: reqId,
                            offset: 0, length: 32, crc: 0, body: body)
        case .fsDelete:
            return response(op: op, slot: slot, status: 0, reqId: reqId,
                            offset: 4096, length: 0, crc: 0, body: [])
        case .delete, .abort, .none:
            return response(op: op, slot: slot, status: 0, reqId: reqId, offset: 0, length: 0, crc: 0, body: [])
        }
    }

    var dataStatus = 0

    private static func writeU16(_ value: Int, to bytes: inout [UInt8], at offset: Int) {
        bytes[offset] = UInt8(value & 0xFF)
        bytes[offset + 1] = UInt8((value >> 8) & 0xFF)
    }

    private static func writeU16(_ value: UInt16, to bytes: inout [UInt8], at offset: Int) {
        writeU16(Int(value), to: &bytes, at: offset)
    }

    private static func writeU32(_ value: UInt32, to bytes: inout [UInt8], at offset: Int) {
        for index in 0..<4 {
            bytes[offset + index] = UInt8((value >> (index * 8)) & 0xFF)
        }
    }

    private static func writeU32(_ value: Int, to bytes: inout [UInt8], at offset: Int) {
        writeU32(UInt32(value), to: &bytes, at: offset)
    }

    func close() {}
}

final class MthClientTests: XCTestCase {
    private func themeFixture() throws -> [UInt8] {
        let base = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")
        let url = base.appendingPathComponent("eva_system01.ntm")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("第三方主题夹具未随仓库分发：eva_system01.ntm")
        }
        return [UInt8](try Data(contentsOf: url))
    }

    func testUploadRoundTrip() throws {
        let channel = FakeRpcChannel()
        let client = MthClient(channel: channel)
        let data = try themeFixture()
        let package = try NtmPackage.validate(data)

        var lastProgress = 0
        let slot = try client.upload(package, data: data, autoActivate: true) { offset, total, _ in
            XCTAssertEqual(total, data.count)
            lastProgress = offset
        }
        XCTAssertEqual(slot, 3)
        XCTAssertEqual(lastProgress, data.count)
        XCTAssertEqual(channel.uploadedBytes, data)
        XCTAssertEqual(channel.installedSlot, 3)
        XCTAssertEqual(channel.calls.first, MthClient.Op.hello.rawValue)
        XCTAssertEqual(channel.calls.last, MthClient.Op.commit.rawValue)
    }

    func testUploadRejectsFatalStatus() throws {
        let channel = FakeRpcChannel()
        channel.commitStatus = MthStatus.moving.rawValue
        let client = MthClient(channel: channel)
        let data = try themeFixture()
        let package = try NtmPackage.validate(data)
        XCTAssertThrowsError(try client.upload(package, data: data, autoActivate: true)) { error in
            XCTAssertTrue(error.localizedDescription.contains("车速未归零"), error.localizedDescription)
        }
        XCTAssertTrue(channel.calls.contains(MthClient.Op.abort.rawValue))
    }

    func testUploadStopsImmediatelyWhenDashboardReportsNoSpace() throws {
        let channel = FakeRpcChannel()
        channel.dataStatus = MthStatus.noSpace.rawValue
        let client = MthClient(channel: channel)
        let data = try themeFixture()
        let package = try NtmPackage.validate(data)

        XCTAssertThrowsError(try client.upload(package, data: data, autoActivate: true)) { error in
            XCTAssertTrue(error.localizedDescription.contains("空间不足"), error.localizedDescription)
        }
        XCTAssertEqual(channel.calls.filter { $0 == MthClient.Op.begin.rawValue }.count, 1)
    }

    func testCatalogParsing() throws {
        let channel = FakeRpcChannel()
        channel.uploadedBytes = [1, 2, 3, 4]
        let client = MthClient(channel: channel)
        let catalog = try client.catalog()
        XCTAssertEqual(catalog.activeSlot, 3)
        XCTAssertEqual(catalog.maxThemeBytes, 1_048_576)
        XCTAssertEqual(catalog.seq, 77)
        XCTAssertEqual(catalog.slots.count, 8)
        XCTAssertEqual(catalog.slots[3].slug, "eva_system01")
        XCTAssertEqual(catalog.slots[3].size, 4)
        XCTAssertTrue(catalog.slots[3].used)
        XCTAssertFalse(catalog.slots[0].used)
    }

    func testSelectAndDelete() throws {
        let channel = FakeRpcChannel()
        let client = MthClient(channel: channel)
        let result = try client.select(slot: 5, expectedSeq: 77, expectedCrc: 0x1234, enforceIdentity: true)
        XCTAssertEqual(result.activeSlot, 5)
        try client.delete(slot: 5, expectedSeq: 77, expectedCrc: 0x1234, enforceIdentity: true)
        XCTAssertEqual(Array(channel.calls.suffix(2)), [MthClient.Op.select.rawValue, MthClient.Op.delete.rawValue])
    }

    func testSmartRangeStatusAndConfiguration() throws {
        let channel = FakeRpcChannel()
        let client = MthClient(channel: channel)

        let status = try client.smartRangeStatus()
        XCTAssertEqual(status.capacityDah, 570)
        XCTAssertEqual(status.ambientTempC, -5)
        XCTAssertEqual(status.lifetimeKm, 1234)
        XCTAssertTrue(status.isEnabled)
        XCTAssertTrue(status.isLiveCurrOk)

        let updated = try client.configureSmartRange(capacityDah: 1400, resetLearning: true)
        XCTAssertEqual(updated.capacityDah, 1400)
        XCTAssertEqual(channel.calls.suffix(1).first, MthClient.Op.rangeSet.rawValue)
        XCTAssertEqual(channel.lastRequestSlot, 1)
        XCTAssertEqual(channel.lastRequestOffset, 1400)
    }

    func testSmartRangeRejectsOutOfRangeCapacity() throws {
        let client = MthClient(channel: FakeRpcChannel())
        XCTAssertThrowsError(try client.configureSmartRange(capacityDah: 99))
        XCTAssertThrowsError(try client.configureSmartRange(capacityDah: 2501))
    }

    func testFilesystemStatListingAndSafeDeletion() throws {
        let channel = FakeRpcChannel()
        let client = MthClient(channel: channel)

        let stats = try client.fsStat()
        XCTAssertEqual(stats.totalBytes, 2_000_000)
        XCTAssertEqual(stats.orphanFiles, 2)

        let cleaned = try client.fsStat(cleanOrphans: true)
        XCTAssertEqual(cleaned.reclaimedBytes, 12_000)
        XCTAssertEqual(cleaned.reclaimedFiles, 2)
        XCTAssertEqual(channel.lastRequestSlot, 1)

        let entries = try client.listFsDir(path: "/data/")
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].fullPath, "/data/mios")
        XCTAssertTrue(entries[0].isDirectory)
        XCTAssertFalse(entries[0].canDelete)

        XCTAssertThrowsError(try client.listFsDir(path: "/data/../etc"))
        let files = try client.listFsDir(path: "/data/mios")
        XCTAssertTrue(files[0].canDelete)
        XCTAssertEqual(try client.deleteFsEntry(files[0]), 4096)
        XCTAssertEqual(channel.lastRequestPayload, Array("/data/mios/orphan.ntm".utf8) + [0])
        let systemFile = MthClient.FsEntry(name: "system.cfg",
                                           fullPath: "/data/system.cfg",
                                           size: 1024,
                                           isDirectory: false,
                                           tag: 0)
        XCTAssertThrowsError(try client.deleteFsEntry(systemFile))
    }
}
