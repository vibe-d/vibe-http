//module vibe.http.internal.hpack.tables;
module vibe.http.internal.http2.hpack.tables;

import vibe.http.internal.http2.hpack.exception;

import vibe.http.status;
import vibe.http.common;
import vibe.core.log;
import vibe.core.sync;
import vibe.container.ringbuffer : RingBuffer;

import std.variant;
import std.traits;
import std.meta;
import std.range;
import std.algorithm.iteration;
import std.math : log10;
import taggedalgebraic;

alias HTTP2SettingValue = uint;

// 4096 octets
enum DEFAULT_DYNAMIC_TABLE_SIZE = 4096;

/*
	2.3.  Indexing Tables
	HPACK uses two tables for associating header fields to indexes.  The
	static table (see Section 2.3.1) is predefined and contains common
	header fields (most of them with an empty value).  The dynamic table
	(see Section 2.3.2) is dynamic and can be used by the encoder to
	index header fields repeated in the encoded header lists.
	These two tables are combined into a single address space for
	defining index values (see Section 2.3.3).

	2.3.1.  Static Table
	The static table consists of a predefined static list of header
	fields.  Its entries are defined in Appendix A.

	2.3.2.  Dynamic Table
	The dynamic table consists of a list of header fields maintained in
	first-in, first-out order.  The first and newest entry in a dynamic
	table is at the lowest index, and the oldest entry of a dynamic tabl
	is at the highest index.
	The dynamic table is initially empty.  Entries are added as each
	header block is decompressed.
	The dynamic table is initially empty.  Entries are added as each
	header block is decompressed.
	The dynamic table can contain duplicate entries (i.e., entries with
	the same name and same value).  Therefore, duplicate entries MUST NOT
	be treated as an error by a decoder.
	The encoder decides how to update the dynamic table and as such can
	control how much memory is used by the dynamic table.  To limit the
	memory requirements of the decoder, the dynamic table size is
	strictly bounded (see Section 4.2).
	The decoder updates the dynamic table during the processing of a list
	of header field representations (see Section 3.2).
*/

// wraps a header field = name:value
struct HTTP2HeaderTableField {
	private union HeaderValueFields {
		string str;
		string[] strarr;
		HTTPStatus status;
		HTTPMethod method;
	}

	alias HeaderValue = TaggedUnion!HeaderValueFields;

	string name;
	HeaderValue value;
	bool index = true;
	bool neverIndex = false;

	// initializers
	this(T)(string n, T v) @safe
	{
		name = n;
		value = v;
	}

	this(R)(R t) @safe if (is(ElementType!R : string))
	{
		assert(t.length == 2, "Invalid range for HTTP2HeaderTableField initializer");
		this(t[0], t[1]);
	}

	@property string valueString()
	const @safe nothrow
	{
		import std.conv : to;

		// FIME: This conversion needs to be verified for correctness. The previous
		//        implementation just used value.to!string, which is definitely wrong.
		final switch (value.kind) with (HTTP2HeaderTableField.HeaderValue.Kind) {
			case str:
				return value.strValue;
			case strarr:
				return join(value.strarrValue, " ");
			case status:
				return (cast(int)value.statusValue).to!string;
			case method:
				return httpMethodString(value.methodValue);
		}
	}
}

// fixed as per HPACK RFC
immutable size_t STATIC_TABLE_SIZE = 61;

/** static table to index most common headers

	fixed size, fixed order of entries (read only)
	cannot be updated while decoding a header block
*/
static immutable HTTP2HeaderTableField[STATIC_TABLE_SIZE + 1] StaticTable;

shared static this()
{
	StaticTable = [
		HTTP2HeaderTableField("", ""), // 0 index is not allowed
		HTTP2HeaderTableField(":authority", ""),
		HTTP2HeaderTableField(":method", HTTPMethod.GET),
		HTTP2HeaderTableField(":method", HTTPMethod.POST),
		HTTP2HeaderTableField(":path", "/"),
		HTTP2HeaderTableField(":path", "/index.html"),
		HTTP2HeaderTableField(":scheme", "http"),
		HTTP2HeaderTableField(":scheme", "https"),
		HTTP2HeaderTableField(":status", HTTPStatus.ok), // 200
		HTTP2HeaderTableField(":status", HTTPStatus.noContent), // 204
		HTTP2HeaderTableField(":status", HTTPStatus.partialContent), // 206
		HTTP2HeaderTableField(":status", HTTPStatus.notModified), // 304
		HTTP2HeaderTableField(":status", HTTPStatus.badRequest), // 400
		HTTP2HeaderTableField(":status", HTTPStatus.notFound), // 404
		HTTP2HeaderTableField(":status", HTTPStatus.internalServerError), // 500
		HTTP2HeaderTableField("accept-charset", ""),
		HTTP2HeaderTableField("accept-encoding", ["gzip", "deflate"]),
		HTTP2HeaderTableField("accept-language", ""),
		HTTP2HeaderTableField("accept-ranges", ""),
		HTTP2HeaderTableField("accept", ""),
		HTTP2HeaderTableField("access-control-allow-origin", ""),
		HTTP2HeaderTableField("age", ""),
		HTTP2HeaderTableField("allow", ""),
		HTTP2HeaderTableField("authorization", ""),
		HTTP2HeaderTableField("cache-control", ""),
		HTTP2HeaderTableField("content-disposition", ""),
		HTTP2HeaderTableField("content-encoding", ""),
		HTTP2HeaderTableField("content-language", ""),
		HTTP2HeaderTableField("content-length", ""),
		HTTP2HeaderTableField("content-location", ""),
		HTTP2HeaderTableField("content-range", ""),
		HTTP2HeaderTableField("content-type", ""),
		HTTP2HeaderTableField("cookie", ""),
		HTTP2HeaderTableField("date", ""),
		HTTP2HeaderTableField("etag", ""),
		HTTP2HeaderTableField("expect", ""),
		HTTP2HeaderTableField("expires", ""),
		HTTP2HeaderTableField("from", ""),
		HTTP2HeaderTableField("host", ""),
		HTTP2HeaderTableField("if-match", ""),
		HTTP2HeaderTableField("if-modified-since", ""),
		HTTP2HeaderTableField("if-none-match", ""),
		HTTP2HeaderTableField("if-range", ""),
		HTTP2HeaderTableField("if-unmodified-since", ""),
		HTTP2HeaderTableField("last-modified", ""),
		HTTP2HeaderTableField("link", ""),
		HTTP2HeaderTableField("location", ""),
		HTTP2HeaderTableField("max-forwards", ""),
		HTTP2HeaderTableField("proxy-authenticate", ""),
		HTTP2HeaderTableField("proxy-authorization", ""),
		HTTP2HeaderTableField("range", ""),
		HTTP2HeaderTableField("referer", ""),
		HTTP2HeaderTableField("refresh", ""),
		HTTP2HeaderTableField("retry-after", ""),
		HTTP2HeaderTableField("server", ""),
		HTTP2HeaderTableField("set-cookie", ""),
		HTTP2HeaderTableField("strict-transport-security", ""),
		HTTP2HeaderTableField("transfer-encoding", ""),
		HTTP2HeaderTableField("user-agent", ""),
		HTTP2HeaderTableField("vary", ""),
		HTTP2HeaderTableField("via", ""),
		HTTP2HeaderTableField("www-authenticate", "")
	];
}

private ref immutable(HTTP2HeaderTableField) getStaticTableEntry(size_t key) @safe @nogc
{
	assert(key > 0 && key < StaticTable.length, "Invalid static table index");
	return StaticTable[key];
}

// compute size of an entry as per RFC
HTTP2SettingValue computeEntrySize(HTTP2HeaderTableField f) @safe
{
	alias k = HTTP2HeaderTableField.value.Kind;
	HTTP2SettingValue ret = cast(HTTP2SettingValue)f.name.length + 32;

	final switch (f.value.kind) {
		case k.str:
			ret += f.value.value!string.length;
			break;
		case k.strarr:
			ret += f.value
				.value!(string[])
				.map!(s => s.length)
				.sum();
			break;
		case k.status:
			ret += cast(size_t)log10(cast(double)f.value.value!HTTPStatus) + 1;
			break;
		case k.method:
			ret += httpMethodString(f.value.value!HTTPMethod).length;
			break;
	}
	return ret;
}

private struct DynamicTable {
	private {
		// minimum size of an entry as per RFC 7541, section 4.1: the entry
		// size is name.length + value.length + 32 octets, so even an empty
		// header field occupies 32 octets of the dynamic table
		enum minEntrySize = 32;

		// default table is 4096 octets; sized to hold the maximum possible
		// number of entries (4096 / 32 == 128) instead of
		// DEFAULT_DYNAMIC_TABLE_SIZE / HTTP2HeaderTableField.sizeof (85), which
		// overflowed once more than 85 entries were inserted (see the
		// unittest below)
		RingBuffer!(HTTP2HeaderTableField, DEFAULT_DYNAMIC_TABLE_SIZE / minEntrySize, false) m_table;

		// extra table is a circular buffer, initially empty, used when
		// maxsize > DEFAULT_DYNAMIC_TABLE_SIZE or when the default table
		// is full; grown lazily in insert() as entries are added
		RingBuffer!HTTP2HeaderTableField m_extraTable;

		// as defined in SETTINGS_HEADER_TABLE_SIZE
		HTTP2SettingValue m_maxsize;

		// current size
		size_t m_size = 0;

		// last index (table index starts from 1)
		size_t m_index = 0;

		// extra table index (starts from 0)
		size_t m_extraIndex = 0;
	}

	this(HTTP2SettingValue ms) @trusted nothrow
	{
		m_maxsize = ms;
	}

	@property void dispose() nothrow
	{
		m_extraTable.dispose();
	}

	// number of elements inside dynamic table
	@property size_t size() @safe @nogc
	{
		return m_size;
	}

	@property size_t index() @safe @nogc
	{
		return m_index;
	}

	HTTP2HeaderTableField opIndex(size_t idx) @safe @nogc
	{
		size_t totIndex = m_index + m_extraIndex;
		assert(idx > 0 && idx <= totIndex, "Invalid table index");
		if (idx > m_index && idx < totIndex)
			return m_extraTable[idx - m_index];
		else
			return m_table[idx - 1];
	}

	// insert at the head
	void insert(HTTP2HeaderTableField header) @safe
	{
		auto nsize = computeEntrySize(header);
		// ensure that the new entry does not exceed table capacity
		while (m_size + nsize > m_maxsize) {
			//logDebug("Maximum header table size exceeded"); // requires gc
			remove();
		}

		// insert; entries that do not fit into the 4096 octet budget go to
		// the extra table. The full check is defense in depth: the fixed
		// table is sized to hold the maximum possible number of entries
		// (4096 / 32), but an entry must never be written into a full
		// fixed-capacity ring buffer, no matter how m_maxsize evolves or
		// how entry sizes are accounted.
		if (m_size + nsize > DEFAULT_DYNAMIC_TABLE_SIZE || m_table.full) {
			// grow the extra table lazily; it needs at most
			// (m_maxsize - DEFAULT_DYNAMIC_TABLE_SIZE) / 32 slots
			if (m_extraTable.full)
				m_extraTable.capacity = m_extraTable.capacity * 2 + 1;
			m_extraTable.put(header);
			m_extraIndex++;
		} else {
			m_table.put(header);
			m_index++;
		}

		m_size += nsize;
	}

	// evict an entry
	void remove() @safe
	{
		enforceHPACK(!m_table.empty, "Cannot remove element from empty table");

		if (m_extraIndex > 0) {
			m_size -= computeEntrySize(m_extraTable.back);
			m_extraTable.removeFront();
			m_extraIndex--;
		} else {
			m_size -= computeEntrySize(m_table.back);
			m_table.removeFront();
			m_index--;
		}
	}

	/*
		new size should be lower than the max set one
		after size is successfully changed, an ACK has to be sent
		multiple changes between two header fields are possible
		if multiple changes occour, only the smallest maximum size
		requested has to be acknowledged
	*/
	void updateSize(HTTP2SettingValue sz) @safe @nogc
	{
		m_maxsize = sz;
	}
}

/*
	Regression test: out-of-bounds write in DynamicTable, triggerable via
	a single crafted HEADERS frame.

	The dynamic table is implemented as a FIXED-capacity
	RingBuffer!(HTTP2HeaderTableField, N, false) whose slot count N was derived
	from the in-memory struct size (DEFAULT_DYNAMIC_TABLE_SIZE /
	HTTP2HeaderTableField.sizeof, i.e. 4096 / 48 == 85 slots). However, RFC 7541
	section 4.1 defines the table size of an entry as name.length + value.length
	+ 32 octets, so even a header field with an empty name and value occupies
	32 octets. A 4096 octet dynamic table can therefore legitimately hold up to
	4096 / 32 == 128 entries - up to 43 more than the fixed ring buffer provides
	slots for.

	DynamicTable.insert() routes entries by their RFC octet size (entries go to
	m_table while m_size + nsize <= 4096), so inserting 86 minimum-size entries
	(each encoded on the wire as a 3-byte literal-with-incremental-indexing
	"0x40 0x00 0x00", e.g. one peer-supplied HEADERS frame) attempts an
	86th put into the 85-slot ring buffer. The RingBuffer's only guard is
	`assert(m_fill < m_buffer.length)`:

	  - With bounds checks enabled this aborts the whole process
	    (assertion failure inside library code).
	  - Compiled with `-boundscheck=off` (asserts removed), the insertion
	    corrupts the buffer bookkeeping (m_fill > capacity) and subsequently
	    reads/writes peer-controlled HTTP2HeaderTableField structs (name,
	    value and TaggedUnion payload) outside the valid buffer region -
	    an out-of-bounds write of peer-controlled
	    data over adjacent memory, including DynamicTable's own fields
	    (m_extraTable slice, m_maxsize, m_size, index bookkeeping).

	The same struct-size-based sizing also under-provisioned m_extraTable
	((ms - 4096) / HTTP2HeaderTableField.sizeof slots for what can be up to
	(ms - 4096) / 32 entries) and eagerly allocated it from
	SETTINGS_HEADER_TABLE_SIZE-influenced values.

	The fix enforces that:
	  1. The fixed ring buffer is sized by the RFC minimum entry size of
	     32 octets (4096 / 32 == 128 slots), so it can always hold every
	     entry that fits into the default 4096 octet budget.
	  2. insert() never overflows: if the fixed table is full, the entry
	     falls back to the dynamically grown extra table (defense in depth,
	     also covering dynamic table size updates that raise m_maxsize
	     beyond DEFAULT_DYNAMIC_TABLE_SIZE).
	  3. The extra table is grown lazily to exactly the number of entries
	     actually stored, instead of being pre-sized by struct size.
*/
unittest {
	// sizeof(HTTP2HeaderTableField) (48) is larger than the RFC minimum entry
	// size of 32 octets, which is what made the pre-fix ring buffer overflow.
	static assert(HTTP2HeaderTableField.sizeof > 32);

	// minimum-size entry: empty name + empty value -> 32 octets per RFC 7541
	auto empty = HTTP2HeaderTableField("", "");
	assert(computeEntrySize(empty) == 32);

	DynamicTable dt = DynamicTable(DEFAULT_DYNAMIC_TABLE_SIZE);

	// 200 minimum-size entries: 200 * 32 = 6400 octets, far more than both
	// the 4096 octet budget and the pre-fix ring capacity of 85 slots. The
	// 86th insertion used to hit the assert-only overflow guard of the
	// fixed-capacity RingBuffer.
	foreach (i; 0 .. 200) {
		dt.insert(empty);
		// octet budget must never be exceeded
		assert(dt.size <= DEFAULT_DYNAMIC_TABLE_SIZE);
		// at most 4096 / 32 == 128 entries can be live at any time
		assert(dt.index <= DEFAULT_DYNAMIC_TABLE_SIZE / 32);
	}

	// steady state: table full with the maximum possible number of entries,
	// oldest entries continuously evicted (FIFO)
	assert(dt.size == DEFAULT_DYNAMIC_TABLE_SIZE);
	assert(dt.index == DEFAULT_DYNAMIC_TABLE_SIZE / 32);

	// newest entry is retrievable at the highest dynamic table index
	auto marker = HTTP2HeaderTableField("marker", "value");
	dt.insert(marker);
	assert(dt.size <= DEFAULT_DYNAMIC_TABLE_SIZE);
	assert(dt[dt.index].name == "marker");
	assert(dt[dt.index].valueString == "value");

	// eviction/FIFO semantics on a small table with distinct entries
	// ("one"/"two"/"three" occupy 35/35/37 octets; a 72 octet table holds
	// exactly two of them)
	DynamicTable small = DynamicTable(72);
	small.insert(HTTP2HeaderTableField("one", ""));
	small.insert(HTTP2HeaderTableField("two", ""));
	small.insert(HTTP2HeaderTableField("three", "")); // evicts "one"
	assert(small.index == 2);
	assert(small.size == 72);
	assert(small[1].name == "two"); // lowest index = oldest live entry
	assert(small[2].name == "three"); // highest index = newest entry

	// same scenario through the public IndexingTable interface
	IndexingTable itable = IndexingTable(DEFAULT_DYNAMIC_TABLE_SIZE);
	foreach (i; 0 .. 200)
		itable.insert(empty);
	assert(itable.size <= STATIC_TABLE_SIZE + DEFAULT_DYNAMIC_TABLE_SIZE / 32 + 1);

	auto imarker = HTTP2HeaderTableField("marker", "value");
	itable.insert(imarker);
	assert(itable.size <= STATIC_TABLE_SIZE + DEFAULT_DYNAMIC_TABLE_SIZE / 32 + 1);
	assert(itable[STATIC_TABLE_SIZE + 1].name == "marker");
	assert(itable[STATIC_TABLE_SIZE + 1].valueString == "value");
}

// defense in depth: a dynamic table size update that raises the maximum
// above the default must not overflow the fixed ring buffer either; entries
// beyond the 4096 octet budget have to spill into the lazily grown extra table
unittest {
	DynamicTable dt = DynamicTable(DEFAULT_DYNAMIC_TABLE_SIZE);
	dt.updateSize(DEFAULT_DYNAMIC_TABLE_SIZE * 4);

	auto empty = HTTP2HeaderTableField("", "");
	foreach (i; 0 .. 512) { // 512 * 32 == 16384 octets == 4 * 4096
		dt.insert(empty);
		assert(dt.size <= DEFAULT_DYNAMIC_TABLE_SIZE * 4);
		// the fixed table never holds more than 4096 / 32 == 128 entries,
		// everything beyond that spills into the (lazily grown) extra table
		assert(dt.index <= DEFAULT_DYNAMIC_TABLE_SIZE / 32);
		assert(dt.index + dt.m_extraIndex == i + 1);
	}

	// all entries exceeding the default budget live in the extra table
	assert(dt.index == DEFAULT_DYNAMIC_TABLE_SIZE / 32);
	assert(dt.size == DEFAULT_DYNAMIC_TABLE_SIZE * 4);
	assert(dt.m_extraIndex == 512 - DEFAULT_DYNAMIC_TABLE_SIZE / 32);

	// shrinking the maximum size evicts extra-table entries first and
	// drains everything back down to the new budget
	dt.updateSize(DEFAULT_DYNAMIC_TABLE_SIZE);
	dt.insert(empty);
	assert(dt.size <= DEFAULT_DYNAMIC_TABLE_SIZE);
	assert(dt.index <= DEFAULT_DYNAMIC_TABLE_SIZE / 32);
	assert(dt.m_extraIndex == 0);
}

unittest {
	// static table
	auto a = getStaticTableEntry(1);
	static assert(is(typeof(a) == immutable(HTTP2HeaderTableField)));
	assert(a.name == ":authority");
	assert(getStaticTableEntry(2).name == ":method" && getStaticTableEntry(2)
			.value.methodValue == HTTPMethod.GET);

	DynamicTable dt = DynamicTable(DEFAULT_DYNAMIC_TABLE_SIZE + 2048);
	assert(dt.size == 0);
	assert(dt.index == 0);

	// dynamic table
	import std.algorithm.comparison : equal;

	auto h = HTTP2HeaderTableField("test", "testval");
	dt.insert(h);
	assert(dt.size > 0);
	assert(dt.index == 1);
	assert(dt[dt.index].name == "test");

	dt.remove();
	assert(dt.size == 0);
	assert(dt.index == 0);
}

/** provides an unified address space through operator overloading

	this is the only interface that will be used for the two tables
*/
struct IndexingTable {
	private {
		DynamicTable m_dynamic;
		RecursiveTaskMutex m_lock;
	}

	// requires the maximum size for the dynamic table
	this(HTTP2SettingValue ms) @trusted nothrow
	{
		m_dynamic = DynamicTable(ms);
		try
			m_lock = new RecursiveTaskMutex;
		catch (Exception e)
			assert(false, e.msg);
	}

	~this()
	nothrow
	{
		m_dynamic.dispose();
	}

	@property size_t size() @safe @nogc
	{
		return STATIC_TABLE_SIZE + m_dynamic.index + 1;
	}

	@property bool empty() @safe @nogc
	{
		return m_dynamic.size == 0;
	}

	@property HTTP2HeaderTableField front() @safe
	{
		return this[0];
	}

	@property void popFront() @safe
	{
		assert(!empty, "Cannot call popFront on an empty dynamic table");
		m_lock.performLocked!({ m_dynamic.remove(); });
	}

	// element retrieval
	HTTP2HeaderTableField opIndex(size_t idx) @safe
	{
		enforceHPACK(idx > 0 && idx < size(), "Invalid HPACK table index");

		if (idx < STATIC_TABLE_SIZE + 1)
			return getStaticTableEntry(idx);
		else
			return m_dynamic[m_dynamic.index - (idx - STATIC_TABLE_SIZE) + 1];
	}

	// dollar == size
	// +1 to mantain consistency with the dollar operator
	size_t opDollar() @safe @nogc
	{
		return size();
	}

	// assignment can only be done on the dynamic table
	void insert(HTTP2HeaderTableField hf) @safe
	{
		m_lock.performLocked!({ m_dynamic.insert(hf); });
	}

	// update max dynamic table size
	void updateSize(HTTP2SettingValue sz) @safe
	{
		m_lock.performLocked!({ m_dynamic.updateSize(sz); });
	}
}

unittest {
	// indexing table
	IndexingTable table = IndexingTable(DEFAULT_DYNAMIC_TABLE_SIZE);
	assert(table[2].name == ":method" && table[2].value.methodValue == HTTPMethod.GET);

	// assignment
	auto h = HTTP2HeaderTableField("test", "testval");
	table.insert(h);
	assert(table.size == STATIC_TABLE_SIZE + 2);
	assert(table[STATIC_TABLE_SIZE + 1].name == "test");

	auto h2 = HTTP2HeaderTableField("test2", "testval2");
	table.insert(h2);
	assert(table.size == STATIC_TABLE_SIZE + 3);
	assert(table[STATIC_TABLE_SIZE + 1].name == "test2");

	// dollar
	auto h3 = HTTP2HeaderTableField("test3", "testval3");
	table.insert(h3);
	assert(table.size == STATIC_TABLE_SIZE + 4);
	assert(table[$ - 1].name == "test");
	assert(table[$ - 2].name == "test2");
	assert(table[STATIC_TABLE_SIZE + 1].name == "test3");

	// test removal on full table

	HTTP2SettingValue hts = computeEntrySize(h); // only one header
	IndexingTable t2 = IndexingTable(hts);
	t2.insert(h);
	t2.insert(h);
	assert(t2.size == STATIC_TABLE_SIZE + 2);
	assert(t2[STATIC_TABLE_SIZE + 1].name == "test");
	assert(t2[$ - 1].name == "test");

	auto h4 = HTTP2HeaderTableField("", "");
	hts = computeEntrySize(h4); // entry size of an empty field is 32 octets
	assert(hts == 32);
}
