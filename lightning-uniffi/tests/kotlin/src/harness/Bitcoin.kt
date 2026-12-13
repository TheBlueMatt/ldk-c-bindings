// Just enough hand-rolled Bitcoin to fake a chain for LDK: consensus (de)serialization of
// transactions, txids, block headers and a chain of them. No validation of any kind - LDK does
// not check proof of work or input validity, only that blocks connect and what they contain.
package ldktest

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
fun sha256d(data: ByteArray): ByteArray = sha256(sha256(data))

class ByteWriter {
    private val out = ByteArrayOutputStream()
    fun bytes(b: ByteArray) = apply { out.write(b) }
    fun u8(v: Int) = apply { out.write(v and 0xff) }
    fun u32(v: Long) = apply { for (i in 0 until 4) out.write(((v shr (8 * i)) and 0xff).toInt()) }
    fun u64(v: Long) = apply { for (i in 0 until 8) out.write(((v shr (8 * i)) and 0xff).toInt()) }
    fun varint(v: Long) = apply {
        when {
            v < 0xfd -> u8(v.toInt())
            v <= 0xffff -> { u8(0xfd); out.write((v and 0xff).toInt()); out.write(((v shr 8) and 0xff).toInt()) }
            v <= 0xffffffffL -> { u8(0xfe); u32(v) }
            else -> { u8(0xff); u64(v) }
        }
    }
    fun varbytes(b: ByteArray) = apply { varint(b.size.toLong()); bytes(b) }
    fun done(): ByteArray = out.toByteArray()
}

class ByteReader(private val data: ByteArray) {
    var pos = 0
    fun remaining() = data.size - pos
    fun u8(): Int = data[pos++].toInt() and 0xff
    fun peek(off: Int = 0): Int = data[pos + off].toInt() and 0xff
    fun bytes(n: Int): ByteArray = data.copyOfRange(pos, pos + n).also { pos += n }
    fun u32(): Long { var v = 0L; for (i in 0 until 4) v = v or (u8().toLong() shl (8 * i)); return v }
    fun u64(): Long { var v = 0L; for (i in 0 until 8) v = v or (u8().toLong() shl (8 * i)); return v }
    fun varint(): Long = when (val first = u8()) {
        0xfd -> (u8() or (u8() shl 8)).toLong()
        0xfe -> u32()
        0xff -> u64()
        else -> first.toLong()
    }
    fun varbytes(): ByteArray = bytes(varint().toInt())
}

class TxIn(val prevTxid: ByteArray, val prevVout: Long, val scriptSig: ByteArray = ByteArray(0),
           val sequence: Long = 0xffffffffL, val witness: List<ByteArray> = emptyList())
class TxOutput(val valueSat: Long, val scriptPubkey: ByteArray)

/** A transaction in its parsed form; `serialize()` gives the (segwit, when there are witnesses) wire form. */
class Tx(val version: Long, val inputs: List<TxIn>, val outputs: List<TxOutput>, val lockTime: Long) {
    private fun body(w: ByteWriter) {
        w.varint(inputs.size.toLong())
        for (i in inputs) { w.bytes(i.prevTxid); w.u32(i.prevVout); w.varbytes(i.scriptSig); w.u32(i.sequence) }
        w.varint(outputs.size.toLong())
        for (o in outputs) { w.u64(o.valueSat); w.varbytes(o.scriptPubkey) }
    }
    fun serializeNoWitness(): ByteArray = ByteWriter().u32(version).also { body(it) }.u32(lockTime).done()
    fun serialize(): ByteArray {
        if (inputs.all { it.witness.isEmpty() }) return serializeNoWitness()
        val w = ByteWriter().u32(version).u8(0).u8(1)
        body(w)
        for (i in inputs) { w.varint(i.witness.size.toLong()); for (item in i.witness) w.varbytes(item) }
        return w.u32(lockTime).done()
    }
    /** The txid in internal byte order - what LDK's `Txid` custom type carries. */
    fun txid(): ByteArray = sha256d(serializeNoWitness())

    companion object {
        fun parse(raw: ByteArray): Tx {
            val r = ByteReader(raw)
            val version = r.u32()
            val segwit = r.peek() == 0 && r.peek(1) == 1
            if (segwit) { r.u8(); r.u8() }
            val nIn = r.varint().toInt()
            val ins = ArrayList<Triple<ByteArray, Long, Pair<ByteArray, Long>>>()
            repeat(nIn) { val txid = r.bytes(32); val vout = r.u32(); val script = r.varbytes(); val seq = r.u32(); ins.add(Triple(txid, vout, Pair(script, seq))) }
            val outs = ArrayList<TxOutput>()
            repeat(r.varint().toInt()) { val v = r.u64(); outs.add(TxOutput(v, r.varbytes())) }
            val witnesses = ArrayList<List<ByteArray>>()
            if (segwit) repeat(nIn) { witnesses.add(List(r.varint().toInt()) { r.varbytes() }) }
            val lockTime = r.u32()
            check(r.remaining() == 0) { "trailing bytes after transaction" }
            return Tx(version, ins.mapIndexed { idx, i -> TxIn(i.first, i.second, i.third.first, i.third.second, if (segwit) witnesses[idx] else emptyList()) }, outs, lockTime)
        }

        /**
         * A transaction paying `valueSat` to `scriptPubkey` from a made-up input carrying a dummy
         * witness (LDK refuses funding transactions with non-witness inputs).
         */
        fun funding(scriptPubkey: ByteArray, valueSat: Long, salt: Int = 0): Tx =
            Tx(2, listOf(TxIn(ByteArray(32) { (0x42 + salt).toByte() }, 0, witness = listOf(byteArrayOf(1)))),
                listOf(TxOutput(valueSat, scriptPubkey)), 0)
    }
}

class Block(val header: ByteArray, val height: Int, val txs: List<ByteArray>) {
    val hash: ByteArray get() = sha256d(header)
    /** The block in consensus encoding (what the `Block` custom type carries). */
    fun serialize(): ByteArray = ByteWriter().bytes(header).varint(txs.size.toLong()).also { w -> txs.forEach { w.bytes(it) } }.done()
}

/** A linear fake chain. Shared by all nodes of a test, which each track how far they have synced. */
class FakeChain(genesisHash: ByteArray) {
    val blocks = ArrayList<Block>()
    var tipHash: ByteArray = genesisHash
        private set
    var height = 0
        private set

    private fun merkleRoot(txids: List<ByteArray>): ByteArray {
        if (txids.isEmpty()) return ByteArray(32)
        var level = txids
        while (level.size > 1) {
            level = level.chunked(2).map { sha256d(it[0] + (if (it.size > 1) it[1] else it[0])) }
        }
        return level[0]
    }

    fun mine(txs: List<ByteArray> = emptyList()): Block {
        val header = ByteWriter().u32(2).bytes(tipHash)
            .bytes(merkleRoot(txs.map { Tx.parse(it).txid() }))
            .u32(42L + height).u32(0x207fffffL).u32(height.toLong()).done()
        check(header.size == 80)
        height += 1
        val block = Block(header, height, txs)
        blocks.add(block)
        tipHash = block.hash
        return block
    }
}
