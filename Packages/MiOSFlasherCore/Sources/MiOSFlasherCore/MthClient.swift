import Foundation

/// Theme service (MTH1) on TCP/UDP 16869: catalog listing, `.ntm` upload,
/// slot activation and slot deletion.
public final class MthClient {
    public static let magic: UInt32 = 0x3148_544D   // "MTH1"
    public static let maxSlots = 8
    public static let chunkBytes = 384
    public static let builtinSlot = 255
    public static let defaultPort = 16869
    /// Retry budgets mirrored from the Android implementation.
    public static let maxChunkCrcRetries = 5     // 分片校验重试
    public static let maxLinkAttempts = 6        // 链路波动断点续传
    public static let maxReconcileAttempts = 2   // 重新对齐上传会话
    public static let maxFullCrcAttempts = 2     // 整包 CRC 重试（整包重传）
    public static let maxCatalogAttempts = 3     // UDP 分页目录尝试次数

    public enum Op: UInt8 {
        case hello = 1
        case list = 2
        case begin = 16
        case data = 17
        case commit = 18
        case abort = 19
        case select = 32
        case delete = 33
        case fsStat = 48
        case fsList = 49
        case fsDelete = 50
        case rangeGet = 64
        case rangeSet = 65
    }

    public struct SlotInfo: Identifiable {
        public let slot: Int
        public let used: Bool
        public let flags: Int
        public let size: Int
        public let crc32: UInt32
        public let slug: String
        public let title: String
        public var id: Int { slot }
        public var isBuiltin: Bool { slot == MthClient.builtinSlot }
    }

    public struct Catalog {
        public let activeSlot: Int
        public let activeState: Int
        public let seq: UInt32
        public let maxThemeBytes: Int
        public let slots: [SlotInfo]
    }

    public struct SelectResult {
        public let activeSlot: Int
        public let seq: UInt32
    }

    public struct FsStat {
        public let totalBytes: UInt64
        public let freeBytes: UInt64
        public let usedBytes: UInt64
        public let miosBytes: UInt64
        public let orphanBytes: UInt64
        public let blockSize: Int
        public let miosFiles: Int
        public let orphanFiles: Int
        public let reclaimedBytes: UInt64
        public let reclaimedFiles: Int
    }

    public struct FsEntry: Identifiable {
        public let name: String
        public let fullPath: String
        public let size: UInt64
        public let isDirectory: Bool
        public let tag: Int
        public var id: String { fullPath }

        public var canDelete: Bool {
            let components = fullPath.split(separator: "/", omittingEmptySubsequences: false)
            return fullPath.hasPrefix("/data/mios/")
                && !fullPath.contains("//")
                && !fullPath.contains("\0")
                && !components.contains("..")
                && !components.contains(".")
                && (isDirectory || tag == 2 || tag == 3)
        }
    }

    public struct SmartRangeStatus {
        public let capacityDah: Int
        public let state: Int
        public let flags: Int
        public let qEff01mAh: Int
        public let cEffDah: Int
        public let fullRangeDkm: Int
        public let dispRangeDkm: Int
        public let targetRangeDkm: Int
        public let stockRangeDkm: Int
        public let learnedMaturityDkm: Int
        public let ambientTempC: Int
        public let lifetimeKm: UInt32
        public let liveVoltCv: Int
        public let reservePctX4: Int
        public let coldWeightPct: Int
        public let seq: UInt32

        public var isEnabled: Bool { capacityDah >= 100 && state > 0 }
        public var isProxyPv: Bool { flags & 1 != 0 }
        public var isTempValid: Bool { flags & 2 != 0 && ambientTempC > -1000 }
        public var isLiveVoltOk: Bool { flags & 4 != 0 }
        public var isLiveCurrOk: Bool { flags & 8 != 0 }
        public var isCharging: Bool { flags & 16 != 0 }
    }

    public typealias ProgressHandler = (_ offset: Int, _ total: Int, _ message: String) -> Void

    private var channel: RpcChannel
    private var reqSeq: UInt32

    /// Opens a fresh transport (UDP first, TCP fallback) when the link drops
    /// mid-upload, so `upload` can resume instead of failing the whole theme.
    public var channelFactory: (() throws -> RpcChannel)?

    public init(channel: RpcChannel) {
        self.channel = channel
        let seed = UInt32.random(in: 1000...50_000)
        self.reqSeq = seed
    }

    public var transportLabel: String { channel.label }

    public func close() { channel.close() }

    // MARK: - packets

    public func buildPacket(op: Op,
                            slot: Int,
                            reqId: UInt32,
                            offset: Int,
                            length: Int,
                            crc32: UInt32,
                            payload: [UInt8]) -> [UInt8] {
        var packet = LE.u32(Int(MthClient.magic))
        packet.append(1)                      // version
        packet.append(op.rawValue)
        packet.append(UInt8(slot & 0xFF))
        packet.append(0)                      // status (requests always 0)
        packet.append(contentsOf: LE.u32(Int(reqId)))
        packet.append(contentsOf: LE.u32(offset))
        packet.append(contentsOf: LE.u32(length))
        packet.append(contentsOf: LE.u32(Int(crc32)))
        packet.append(contentsOf: payload)
        return packet
    }

    private func nextReqId() -> UInt32 {
        reqSeq &+= 1
        return reqSeq
    }

    @discardableResult
    private func rpc(_ op: Op,
                     slot: Int,
                     offset: Int = 0,
                     length: Int = 0,
                     crc32: UInt32 = 0,
                     payload: [UInt8] = [],
                     timeout: TimeInterval? = nil) throws -> [UInt8] {
        let reqId = nextReqId()
        let packet = buildPacket(op: op, slot: slot, reqId: reqId, offset: offset, length: length, crc32: crc32, payload: payload)
        let effectiveTimeout = timeout ?? (MthHeader.isFlashOp(op.rawValue) ? 20.0 : 3.0)
        // 通道负责丢弃不匹配包并在截止时间内重试（UDP 5 次 / TCP 排空错位帧），
        // 与 Android 的 udpExchangeWithReqId 行为一致；这里不再整体重发，
        // 否则会在车机已处理请求时制造重复包并加剧流错位。
        let response = try channel.exchange(packet, timeout: effectiveTimeout, expectingOp: op.rawValue, reqId: reqId)
        return try validate(response, op: op, reqId: reqId)
    }

    private func validate(_ response: [UInt8], op: Op, reqId: UInt32) throws -> [UInt8] {
        guard response.count >= 24 else {
            throw NinebotError.transport("响应长度不足 (\(response.count) B)")
        }
        let magic = response.u32le(at: 0)
        let version = Int(response[4])
        let responseOp = Int(response[5])
        let status = Int(response[7])
        let responseReqId = response.u32le(at: 8)
        guard magic == MthClient.magic, version == 1, responseOp == (Int(op.rawValue) | 0x80), responseReqId == reqId else {
            throw NinebotError.transport(String(format: "响应包头校验不匹配 (magic=0x%08X, ver=%d, op=0x%02X, st=%d, req=%u/%u)",
                                                magic, version, responseOp, status, responseReqId, reqId))
        }
        if status != 0 {
            throw MthStatusError(status: status,
                                 responseSlot: Int(response[6]),
                                 responseOffset: Int(response.i32le(at: 12)))
        }
        return response
    }

    // MARK: - operations

    public struct Hello {
        public let maxThemeBytes: Int
        public let abiVersion: Int
    }

    /// `timeout` is the overall budget handed to the transport; the probe in
    /// `openSession` passes a short value so an unreachable UDP port falls
    /// back to TCP quickly.
    public func hello(timeout: TimeInterval? = nil) throws -> Hello {
        let response = try rpc(.hello, slot: 0, timeout: timeout)
        return Hello(maxThemeBytes: Int(response.u32le(at: 12)), abiVersion: Int(response.i32le(at: 16)))
    }

    public func catalog() throws -> Catalog {
        let helloInfo = try hello()
        let listResponse = try listResponse()
        guard listResponse.count >= 536, Int(listResponse.i32le(at: 16)) >= 512 else {
            throw NinebotError.transport("车机目录返回长度异常 (\(listResponse.count) B)")
        }
        let activeSlot = Int(listResponse[6])
        let activeState = Int(listResponse.i32le(at: 12)) & 0xFF
        let seq = listResponse.u32le(at: 20)
        var slots = [SlotInfo]()
        for index in 0..<MthClient.maxSlots {
            let base = index * 64 + 24
            let used = Int(listResponse[base]) != 0
            let flags = Int(listResponse[base + 1])
            let size = Int(listResponse.i32le(at: base + 4))
            let crc = listResponse.u32le(at: base + 8)
            let slug = MthClient.boundedCString(listResponse.slice((base + 12)..<(base + 32))) ?? ""
            let titleRaw = MthClient.boundedCString(listResponse.slice((base + 32)..<(base + 64)))
            let title = (titleRaw == nil || titleRaw!.isEmpty) ? "slot_\(index)" : titleRaw!
            slots.append(SlotInfo(slot: index, used: used, flags: flags, size: size, crc32: crc, slug: slug, title: title))
        }
        return Catalog(activeSlot: activeSlot, activeState: activeState, seq: seq, maxThemeBytes: helloInfo.maxThemeBytes, slots: slots)
    }

    /// UDP transports only carry 256-byte catalog pages, so mirror the Android
    /// paging/merge behaviour (3 attempts, then a TCP session fallback).
    private func listResponse() throws -> [UInt8] {
        if channel.label.hasPrefix("TCP") {
            return try rpc(.list, slot: 0)
        }
        var lastError: Error?
        for _ in 0..<MthClient.maxCatalogAttempts {
            do {
                return try pagedListResponse()
            } catch {
                lastError = error
            }
        }
        if let factory = channelFactory {
            let fallback = try factory()
            defer { fallback.close() }
            let packet = buildPacket(op: .list, slot: 0, reqId: nextReqId(), offset: 0, length: 0, crc32: 0, payload: [])
            let reqId = packet.u32le(at: 8)
            let response = try fallback.exchange(packet, timeout: 8.0, expectingOp: MthClient.Op.list.rawValue, reqId: reqId)
            return try validate(response, op: .list, reqId: reqId)
        }
        throw lastError ?? NinebotError.transport("读取车机目录失败")
    }

    private func pagedListResponse() throws -> [UInt8] {
        let page0 = try rpc(.list, slot: 0, offset: 0, length: 4)
        if page0.count >= 536, Int(page0.i32le(at: 16)) >= 512 {
            return page0
        }
        let page1 = try rpc(.list, slot: 0, offset: 4, length: 4)
        guard page0.count >= 280, page1.count >= 280,
              Int(page0.i32le(at: 16)) == 256, Int(page1.i32le(at: 16)) == 256,
              page0.u32le(at: 20) == page1.u32le(at: 20),
              page0[6] == page1[6],
              page0.i32le(at: 12) == page1.i32le(at: 12) else {
            throw NinebotError.transport("UDP 分页目录返回长度异常 (\(page0.count)/\(page1.count) B)")
        }
        var merged = [UInt8](repeating: 0, count: 536)
        for index in 0..<24 { merged[index] = page1[index] }
        let length512 = LE.u32(512)
        for index in 0..<4 { merged[16 + index] = length512[index] }
        merged.replaceSubrange(24..<280, with: page0[24..<280])
        merged.replaceSubrange(280..<536, with: page1[24..<280])
        return merged
    }

    /// Uploads a validated `.ntm` package; returns the slot the dashboard
    /// committed. Mirrors the Android BEGIN/DATA…/COMMIT sequence, including
    /// its resilience budget: per-chunk CRC retries, link-drop resume from the
    /// last acknowledged offset, session re-alignment, whole-package re-upload
    /// when the dashboard rejects the final CRC, and an indeterminate-commit
    /// error (instead of a blind ABORT) when the link dies during COMMIT.
    public func upload(_ package: NtmPackage,
                       data: [UInt8],
                       autoActivate: Bool,
                       progress: ProgressHandler? = nil) throws -> Int {
        let helloInfo = try hello()
        guard helloInfo.abiVersion == 1 else {
            throw NinebotError.transport("车机 NTM ABI 版本不兼容: \(helloInfo.abiVersion)")
        }
        if helloInfo.maxThemeBytes > 0 && package.totalBytes > helloInfo.maxThemeBytes {
            throw NinebotError.validation("主题大小 (\(package.totalBytes) B) 超过车机上限 (\(helloInfo.maxThemeBytes) B)")
        }

        var slot = -1
        var offset = 0
        var linkAttempts = 0
        var reconcileAttempts = 0
        var crcRetries = 0
        var fullCrcAttempts = 0

        func begin() throws -> Int {
            let response = try rpc(.begin,
                                   slot: autoActivate ? 1 : 0,
                                   offset: 0,
                                   length: package.totalBytes,
                                   crc32: package.fullCrc32,
                                   payload: package.slugBytes20)
            let assigned = Int(response[6])
            guard assigned >= 0 && assigned < MthClient.maxSlots else {
                throw NinebotError.transport("车机分配槽位异常: slot=\(assigned)")
            }
            return assigned
        }

        func reconnect(_ reason: String) throws {
            guard let factory = channelFactory else {
                throw NinebotError.transport(reason)
            }
            channel.close()
            channel = try factory()
            linkAttempts += 1
            progress?(offset, package.totalBytes, "链路波动，自动断点续传 (\(linkAttempts)/\(MthClient.maxLinkAttempts))...")
        }

        do {
            slot = try begin()
            progress?(0, package.totalBytes, "车机分配槽位 #\(slot)，开始上传...")

            while offset < package.totalBytes {
                let length = Swift.min(MthClient.chunkBytes, package.totalBytes - offset)
                let chunk = Array(data[offset..<(offset + length)])
                let chunkCrc = CRC32.checksum(chunk)
                do {
                    let response = try rpc(.data,
                                           slot: slot,
                                           offset: offset,
                                           length: length,
                                           crc32: chunkCrc,
                                           payload: chunk)
                    let responseSlot = Int(response[6])
                    guard responseSlot == slot else {
                        throw NinebotError.transport("车机数据应答槽位不一致 (期望 \(slot), 实际 \(responseSlot))")
                    }
                    let nextOffset = Int(response.i32le(at: 12))
                    guard nextOffset == offset + length else {
                        throw NinebotError.transport("分片确认偏移不一致 (\(nextOffset) != \(offset + length))")
                    }
                    offset = nextOffset
                    crcRetries = 0
                    progress?(offset, package.totalBytes, "已上传 \(offset)/\(package.totalBytes) B")
                } catch let status as MthStatusError where status.mthStatus == .crc {
                    crcRetries += 1
                    guard crcRetries <= MthClient.maxChunkCrcRetries else { throw status }
                    progress?(offset, package.totalBytes, "分片校验重试 (\(crcRetries)/\(MthClient.maxChunkCrcRetries))...")
                } catch let status as MthStatusError {
                    // 车机丢了上传会话（例如重连后槽位失效）：重新 BEGIN 并整包重来
                    guard !status.mthStatus.isFatal else { throw status }
                    guard reconcileAttempts < MthClient.maxReconcileAttempts else { throw status }
                    reconcileAttempts += 1
                    progress?(0, package.totalBytes, "重新对齐上传会话 (\(reconcileAttempts)/\(MthClient.maxReconcileAttempts))...")
                    slot = try begin()
                    offset = 0
                    crcRetries = 0
                } catch {
                    // 传输层异常：重连后从已确认偏移继续
                    guard linkAttempts < MthClient.maxLinkAttempts else { throw error }
                    try reconnect(error.localizedDescription)
                }
            }

            progress?(package.totalBytes, package.totalBytes, "写入 Flash 并执行整包 CRC32 校验...")
            let commitResponse: [UInt8]
            do {
                commitResponse = try rpc(.commit,
                                         slot: slot,
                                         offset: 0,
                                         length: 0,
                                         crc32: package.fullCrc32)
            } catch let status as MthStatusError where status.mthStatus == .crc {
                guard fullCrcAttempts < MthClient.maxFullCrcAttempts else { throw status }
                fullCrcAttempts += 1
                progress?(0, package.totalBytes, "整包 CRC 校验重试，重新上传 (\(fullCrcAttempts)/\(MthClient.maxFullCrcAttempts))...")
                return try upload(package, data: data, autoActivate: autoActivate, progress: progress)
            } catch let status as MthStatusError {
                throw status
            } catch {
                // 链路在 COMMIT 期间断开：槽位可能已写入 Flash，不能再发 ABORT
                throw MthIndeterminateCommitError(slot: slot)
            }

            let installed = Int(commitResponse.i32le(at: 12))
            let active = Int(commitResponse[6])
            guard installed == slot else {
                throw NinebotError.transport("车机提交槽位不一致 (期望=\(slot), installed=\(installed), active=\(active))")
            }
            if autoActivate && active != slot {
                throw NinebotError.transport("槽位已写入但未激活 (active=\(active))")
            }
            progress?(package.totalBytes, package.totalBytes, "槽位 #\(slot) 提交成功")
            return slot
        } catch {
            sendAbort(slot: Swift.max(0, slot))
            throw error
        }
    }

    public func select(slot: Int, expectedSeq: UInt32, expectedCrc: UInt32, enforceIdentity: Bool) throws -> SelectResult {
        let response = try rpc(.select,
                               slot: slot,
                               offset: enforceIdentity ? Int(expectedSeq) : 0,
                               length: enforceIdentity ? 1 : 0,
                               crc32: enforceIdentity ? expectedCrc : 0)
        return SelectResult(activeSlot: Int(response[6]), seq: response.u32le(at: 20))
    }

    public func delete(slot: Int, expectedSeq: UInt32, expectedCrc: UInt32, enforceIdentity: Bool) throws {
        _ = try rpc(.delete,
                    slot: slot,
                    offset: enforceIdentity ? Int(expectedSeq) : 0,
                    length: enforceIdentity ? 1 : 0,
                    crc32: enforceIdentity ? expectedCrc : 0)
    }

    public func smartRangeStatus() throws -> SmartRangeStatus {
        let response = try rpc(.rangeGet, slot: 0)
        return try Self.parseSmartRangeStatus(response)
    }

    public func configureSmartRange(capacityDah: Int, resetLearning: Bool = false) throws -> SmartRangeStatus {
        guard capacityDah == 0 || (capacityDah >= 100 && capacityDah <= 2500) else {
            throw NinebotError.validation("电池容量需为 0 或在 10.0 ~ 250.0 Ah 之间")
        }
        let response = try rpc(.rangeSet,
                               slot: resetLearning ? 1 : 0,
                               offset: capacityDah)
        return try Self.parseSmartRangeStatus(response)
    }

    public func fsStat(cleanOrphans: Bool = false) throws -> FsStat {
        let response = try rpc(.fsStat, slot: cleanOrphans ? 1 : 0)
        guard response.count >= 48, response.i32le(at: 16) >= 24 else {
            throw NinebotError.transport("/data 分区统计返回长度异常 (\(response.count) B)")
        }
        return FsStat(totalBytes: Self.readU32(response, at: 24),
                      freeBytes: Self.readU32(response, at: 28),
                      usedBytes: Self.readU32(response, at: 32),
                      miosBytes: Self.readU32(response, at: 36),
                      orphanBytes: Self.readU32(response, at: 40),
                      blockSize: Int(response[44]) | (Int(response[45]) << 8),
                      miosFiles: Int(response[46]),
                      orphanFiles: Int(response[47]),
                      reclaimedBytes: cleanOrphans ? Self.readU32(response, at: 12) : 0,
                      reclaimedFiles: cleanOrphans ? Int(response[6]) : 0)
    }

    public func listFsDir(path: String) throws -> [FsEntry] {
        let normalizedPath = try Self.normalizeDataPath(path, allowRoot: true)
        let payload = Array(normalizedPath.utf8) + [0]
        var entries = [FsEntry]()
        var offset = 0
        var finished = false

        for _ in 0..<64 {
            let response = try rpc(.fsList, slot: 0, offset: offset, length: 4, payload: payload)
            let count = Int(response.i32le(at: 12))
            guard count >= 0, count <= 4,
                  response.i32le(at: 16) >= count * 72,
                  response.count >= 24 + count * 72 else {
                throw NinebotError.transport("目录分页返回异常 (cnt=\(count), len=\(response.count))")
            }
            for index in 0..<count {
                let base = 24 + index * 72
                let nameBytes = response[(base + 8)..<(base + 72)]
                guard let end = nameBytes.firstIndex(of: 0) else {
                    throw NinebotError.transport("目录项名称缺少结束符")
                }
                let name = String(decoding: nameBytes[..<end], as: UTF8.self)
                guard !name.isEmpty, name != ".", name != ".." else { continue }
                guard !name.contains("/") else {
                    throw NinebotError.transport("目录项名称包含路径分隔符")
                }
                let childPath = normalizedPath == "/data"
                    ? "/data/\(name)"
                    : "\(normalizedPath)/\(name)"
                entries.append(FsEntry(name: name,
                                       fullPath: childPath,
                                       size: Self.readU32(response, at: base),
                                       isDirectory: response[base + 4] != 0,
                                       tag: Int(response[base + 5])))
            }
            guard count > 0, response[6] != 0 else {
                finished = true
                break
            }
            offset += count
        }
        guard finished else {
            throw NinebotError.transport("目录分页超过安全上限 (64 页)")
        }

        return entries.sorted {
            if $0.fullPath == $1.fullPath { return false }
            if $0.isDirectory != $1.isDirectory { return $0.isDirectory }
            if $0.fullPath == "/data/mios" { return true }
            if $1.fullPath == "/data/mios" { return false }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    @discardableResult
    public func deleteFsEntry(_ entry: FsEntry) throws -> UInt64 {
        guard entry.canDelete else {
            throw NinebotError.validation("防砖保护：只能删除 /data/mios 下标记为可清理的项目")
        }
        let normalizedPath = try Self.normalizeDataPath(entry.fullPath, allowRoot: false)
        guard normalizedPath.hasPrefix("/data/mios/") else {
            throw NinebotError.validation("防砖保护：只能删除 /data/mios 下的文件或空目录")
        }
        let entryPayload = Array(normalizedPath.utf8) + [0]
        let response = try rpc(.fsDelete, slot: 0, payload: entryPayload)
        return Self.readU32(response, at: 12)
    }

    public func sendAbort(slot: Int) {
        let packet = buildPacket(op: .abort, slot: slot, reqId: nextReqId(), offset: 0, length: 0, crc32: 0, payload: [])
        _ = try? channel.exchange(packet, timeout: 1.0)
    }

    private static func parseSmartRangeStatus(_ response: [UInt8]) throws -> SmartRangeStatus {
        guard response.count >= 56, response.i32le(at: 16) >= 32 else {
            throw NinebotError.transport("智能续航状态返回长度异常 (\(response.count) B)")
        }
        return SmartRangeStatus(
            capacityDah: readU16(response, at: 24),
            state: Int(response[26]),
            flags: Int(response[27]),
            qEff01mAh: readU16(response, at: 28),
            cEffDah: readU16(response, at: 30),
            fullRangeDkm: readU16(response, at: 32),
            dispRangeDkm: readU16(response, at: 34),
            targetRangeDkm: readU16(response, at: 36),
            stockRangeDkm: readU16(response, at: 38),
            learnedMaturityDkm: readU16(response, at: 40),
            ambientTempC: Int(Int16(bitPattern: UInt16(readU16(response, at: 42)))),
            lifetimeKm: UInt32(readU32(response, at: 44)),
            liveVoltCv: readU16(response, at: 48),
            reservePctX4: Int(response[50]),
            coldWeightPct: Int(response[51]),
            seq: UInt32(readU32(response, at: 52)))
    }

    private static func readU16(_ bytes: [UInt8], at offset: Int) -> Int {
        Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
    }

    private static func readU32(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        UInt64(bytes.u32le(at: offset))
    }

    private static func normalizeDataPath(_ path: String, allowRoot: Bool) throws -> String {
        var normalized = path.trimmingCharacters(in: .whitespacesAndNewlines)
        while normalized.count > 5 && normalized.hasSuffix("/") {
            normalized.removeLast()
        }
        if normalized == "/data" {
            guard allowRoot else {
                throw NinebotError.validation("禁止操作 /data 根目录")
            }
            return normalized
        }
        let components = normalized.split(separator: "/", omittingEmptySubsequences: false)
        guard normalized.hasPrefix("/data/"),
              !normalized.contains("//"),
              !normalized.contains("\0"),
              !components.contains(".."),
              !components.contains("."),
              components.count >= 3,
              normalized.utf8.count < 64 else {
            throw NinebotError.validation("仅允许访问 /data 分区下的合法路径")
        }
        return normalized
    }

    private static func boundedCString(_ bytes: [UInt8]) -> String? {
        guard let end = bytes.firstIndex(of: 0) else { return nil }
        return String(decoding: bytes[0..<end], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
