/** This module implements HTTP/2 Frames, as defined in RFC 7540 under:

	Section 4: Frame overview, Frame header composition (octets) and their meaning
	https://tools.ietf.org/html/rfc7540#section-4

	Section 6: Frame definition according to Frame Type
	https://tools.ietf.org/html/rfc7540#section-6
*/
module vibe.http.internal.http2.frame;

import vibe.http.internal.http2.settings;
import vibe.http.internal.http2.error;

import vibe.internal.array;

import std.typecons;
import std.traits;
import std.range;
import std.array;
import std.exception;
import std.algorithm.iteration;
import std.algorithm.mutation;

enum uint HTTP2HeaderLength = 9;

enum HTTP2FrameFlag : ubyte {
	END_STREAM = 0x1,
	END_HEADERS = 0x4,
	PADDED = 0x8,
	PRIORITY = 0x20,
}
// ACK is the same bit as END_STREAM, used on SETTINGS/PING frames (RFC 7540 §6.2, §6.7)
alias HTTP2FrameFlagACK = HTTP2FrameFlag.END_STREAM;

enum HTTP2FrameType {
	DATA = 0x0,
	HEADERS = 0x1,
	PRIORITY = 0x2,
	RST_STREAM = 0x3,
	SETTINGS = 0x4,
	PUSH_PROMISE = 0x5,
	PING = 0x6,
	GOAWAY = 0x7,
	WINDOW_UPDATE = 0x8,
	CONTINUATION = 0x9
}

/*** FRAME PARSING ***/

/// updated by `unpackHTTP2Frame`
struct HTTP2FrameStreamDependency {
	bool exclusive = false;
	bool isPushPromise = false;
	uint streamId = 0;
	ubyte weight = 0;

	@property bool isSet() @safe @nogc
	{
		return streamId != 0;
	}

	/// not @nogc: the error path allocates an HTTP2Exception
	void fill(R)(ref R src) @safe if (is(ElementType!R : ubyte))
	{
		// the range primitives used below are guarded by asserts only, so the
		// required input size must be validated against the actual input first;
		// 4 bytes are needed for the promised stream id (PUSH_PROMISE),
		// 5 bytes for the stream dependency plus weight otherwise
		enforceHTTP2(src.length >= (isPushPromise ? 4 : 5),
			"Insufficient input for stream dependency", HTTP2Error.PROTOCOL_ERROR);

		uint first = src.takeExactly(4).fromBytes(4);
		exclusive = first & (cast(ulong)1 << 32);
		streamId = first & ((cast(ulong)1 << 32) - 1);
		src.popFrontN(4);

		if (!isPushPromise) {
			weight = src.front;
			src.popFront();
		}
	}
}

/** unpacks a frame putting the payload in `payloadDst` and returning the header

	implements the checks required for each frame type (Section 6 of HTTP/2 RFC)

	Invoked by a possible HTTP/2 request handler, the payload is meant to be handled by
	the caller.

	Note: @nogc-compatible as long as payloadDst.put is @nogc (AllocAppender.put isn't)
*/
HTTP2FrameHeader unpackHTTP2Frame(R, T)(ref R payloadDst, T src, ref bool endStream, ref bool endHeaders, ref bool ack, ref HTTP2FrameStreamDependency sdep) @safe
{
	auto header = unpackHTTP2FrameHeader(src);
	unpackHTTP2Frame(payloadDst, src, header, endStream, endHeaders, ack, sdep);
	return header;
}

/// ditto
void unpackHTTP2Frame(R, T)(ref R payloadDst, T src, HTTP2FrameHeader header, ref bool endStream, ref bool endHeaders, ref bool ack, ref HTTP2FrameStreamDependency sdep) @safe
{
	size_t len = header.payloadLength;

	switch (header.type) {
		case HTTP2FrameType.DATA:
			if (header.flags & 0x8) { // padding is set, first bit is pad length
				// the frame must actually contain the pad length octet; checking
				// `len` first also keeps `src.front` from reading an empty range
				enforceHTTP2(len >= 1 && src.length >= 1,
					"Frame payload too small for pad length", HTTP2Error.PROTOCOL_ERROR);
				auto pad = cast(size_t)src.front;
				// `len -= pad + 1` must not underflow
				enforceHTTP2(pad + 1 <= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
				len -= pad + 1;
				src.popFront();
				enforceHTTP2(src.length >= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
			}
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			src.popFrontN(header.payloadLength - len - 1); // remove padding
			if (header.flags & 0x1)
				endStream = true;
			break;

		case HTTP2FrameType.HEADERS:
			if (header.flags & 0x8) { // padding is set, first bit is pad length
				// the frame must actually contain the pad length octet; checking
				// `len` first also keeps `src.front` from reading an empty range
				enforceHTTP2(len >= 1 && src.length >= 1,
					"Frame payload too small for pad length", HTTP2Error.PROTOCOL_ERROR);
				auto pad = cast(size_t)src.front;
				// `len -= pad + 1` must not underflow
				enforceHTTP2(pad + 1 <= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
				len -= pad + 1;
				src.popFront();
				enforceHTTP2(src.length >= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
			}
			if (header.flags & 0x20) { // priority is set, fill `sdep`
				// the 5-byte stream dependency must be present so that
				// `len -= 5` cannot underflow
				enforceHTTP2(len >= 5, "Frame payload too small for stream priority",
					HTTP2Error.PROTOCOL_ERROR);
				sdep.fill(src);
				len -= 5;
			}
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			src.popFrontN(header.payloadLength - len - 1); // remove padding
			if (header.flags & 0x1)
				endStream = true;
			if (header.flags & 0x4)
				endHeaders = true;
			break;

		case HTTP2FrameType.PRIORITY:
			enforceHTTP2(len == 5, "Invalid PRIORITY Frame", HTTP2Error.PROTOCOL_ERROR);
			sdep.fill(src);
			break;

		case HTTP2FrameType.RST_STREAM:
			enforceHTTP2(len == 4, "Invalid RST_STREAM Frame", HTTP2Error.PROTOCOL_ERROR);
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			break;

		case HTTP2FrameType.SETTINGS:
			enforceHTTP2(len % 6 == 0, "Invalid SETTINGS Frame (FRAME_SIZE error)", HTTP2Error
					.PROTOCOL_ERROR);
			enforceHTTP2(header.streamId == 0, "Invalid streamId for SETTINGS Frame", HTTP2Error
					.PROTOCOL_ERROR);
			if (header.flags & 0x1) { // this is an ACK frame
				enforceHTTP2(len == 0, "Invalid SETTINGS ACK Frame (FRAME_SIZE error)", HTTP2Error
						.PROTOCOL_ERROR);
				ack = true;
				break;
			}
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			break;

		case HTTP2FrameType.PUSH_PROMISE:
			if (header.flags & 0x8) { // padding is set, first bit is pad length
				// the frame must actually contain the pad length octet; checking
				// `len` first also keeps `src.front` from reading an empty range
				enforceHTTP2(len >= 1 && src.length >= 1,
					"Frame payload too small for pad length", HTTP2Error.PROTOCOL_ERROR);
				auto pad = cast(size_t)src.front;
				// `len -= pad + 1` must not underflow
				enforceHTTP2(pad + 1 <= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
				len -= pad + 1;
				src.popFront();
				enforceHTTP2(src.length >= len, "Invalid pad length", HTTP2Error.PROTOCOL_ERROR);
			}
			// the 4-byte promised stream id must be present so that
			// `len -= 4` cannot underflow
			enforceHTTP2(len >= 4, "Frame payload too small for promised stream id",
				HTTP2Error.PROTOCOL_ERROR);
			sdep.isPushPromise = true;
			sdep.fill(src);
			len -= 4;
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			src.popFrontN(header.payloadLength - len - 1); // remove padding
			if (header.flags & 0x4)
				endHeaders = true;
			break;

		case HTTP2FrameType.PING:
			enforceHTTP2(len == 8, "Invalid PING Frame (FRAME_SIZE error)",
				HTTP2Error.PROTOCOL_ERROR);
			enforceHTTP2(header.streamId == 0, "Invalid streamId for PING Frame",
				HTTP2Error.PROTOCOL_ERROR);
			if (header.flags & 0x1) {
				ack = true;
			}
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			break;

		case HTTP2FrameType.GOAWAY: // GOAWAY is used to close connection (in handler)
			enforceHTTP2(len >= 8, "Invalid GOAWAY Frame (FRAME_SIZE error)",
				HTTP2Error.PROTOCOL_ERROR);
			enforceHTTP2(header.streamId == 0, "Invalid streamId for GOAWAY Frame",
				HTTP2Error.PROTOCOL_ERROR);
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			break;

		case HTTP2FrameType.WINDOW_UPDATE:
			enforceHTTP2(len == 4, "Invalid WINDOW_UPDATE Frame (FRAME_SIZE error)",
				HTTP2Error.PROTOCOL_ERROR);
			foreach (i, b; src.takeExactly(len).enumerate) {
				if (i == 0)
					b &= 0x7F; // reserved bit
				payloadDst.put(b);
				src.popFront();
			}
			break;

		case HTTP2FrameType.CONTINUATION:
			enforceHTTP2(header.streamId != 0, "Invalid streamId for CONTINUATION frame",
				HTTP2Error.PROTOCOL_ERROR);
			foreach (b; src.takeExactly(len)) {
				payloadDst.put(b);
				src.popFront();
			}
			if (header.flags & 0x4)
				endHeaders = true;
			break;

		default:
			enforceHTTP2(false, "Invalid frame header unpacked.", HTTP2Error.PROTOCOL_ERROR);
			break;
	}
}

/* Regression tests: integer underflow in the PADDED / PRIORITY /
	PUSH_PROMISE decoding of `unpackHTTP2Frame`, triggerable by any HTTP/2
	peer with minimal malformed frames.


	`unpackHTTP2Frame` tracks the bytes still belonging to the (de-chunked)
	payload in the `size_t len` variable and subtracts peer-controlled
	frame fields from it without first verifying that the frame actually
	contains the bytes that are being subtracted:

		1. `PADDED` DATA/HEADERS/PUSH_PROMISE frames with `payloadLength == 0`
			read the pad-length octet via `src.front` on an empty payload range
			and computed `len -= padLength + 1`. Reading `front` of, or popping,
			an empty range is guarded by asserts only in Phobos: with bounds
			checks enabled this aborts the server with an `AssertError`, and
			with `-boundscheck=off` it reads out of bounds and wraps
			`src.length` to `size_t.max`. `len` underflows to roughly
			`size_t.max` as well, so the following
			`enforceHTTP2(src.length >= len)` compared `size_t.max >= size_t.max`
			and passed, letting `src.takeExactly(len)` build a ~2^64-octet slice.
		2. `HEADERS` frames with the `PRIORITY` flag called `sdep.fill(src)`,
			which consumes 5 bytes, and then computed `len -= 5` without
			checking `len >= 5`, underflowing `len` whenever fewer than
			5 payload bytes remained (payload lengths 1-4, or after the padding
			subtraction).
		3. `PUSH_PROMISE` frames computed `len -= 4` for the promised stream id
			without checking `len >= 4`, underflowing `len` in the same way.

	The wrapped `len` was then fed to `src.takeExactly(len)`, which slices the
	source range with `src[0 .. len]`: with `-boundscheck=off` (typical of
	production `-release` builds) this silently produces an out-of-bounds view
	of the whole address space that is then copied into the frame payload
	buffer - a remotely triggerable SIGSEGV once the copy faults, disclosing
	whatever heap memory the copy traversed before the fault.

	The fix enforces, before each subtraction, what RFC 7540 §6.1, §6.2 and
	§6.6 require (otherwise the connection is closed with a GOAWAY carrying
	`PROTOCOL_ERROR`):
		- `PADDED` frames must carry at least the pad-length octet (checked
			against both the declared `len` and the actual input range) and
			`padLength + 1 <= len` must hold before `len -= padLength + 1`,
		- `HEADERS` frames with the `PRIORITY` flag must carry the 5-byte
			stream dependency (`len >= 5` before `sdep.fill(src)`/`len -= 5`),
		- `PUSH_PROMISE` frames must carry the 4-byte promised stream id
			(`len >= 4` before `sdep.fill(src)`/`len -= 4`),
		- `HTTP2FrameStreamDependency.fill` validates the available input
			length itself instead of relying on assert-only range primitives.
	Every malformed frame below previously crashed, aborted or read out of
	bounds; they must now all be rejected with an `HTTP2Exception`.
*/
unittest {
	import vibe.internal.array : FixedAppender;
	import std.exception : assertThrown;

	FixedAppender!(ubyte[], 4) payloadDst;
	bool endStream = false;
	bool endHeaders = false;
	bool ack = false;
	HTTP2FrameStreamDependency sdep;
	ubyte[] frame;

	// DATA PADDED with payloadLength == 0: no pad-length octet exists,
	// `len -= padLength + 1` wrapped `len` to ~size_t.max.
	payloadDst.clear;
	frame = [0, 0, 0, 0, 0x08, 0, 0, 0, 1];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// HEADERS PADDED with payloadLength == 0: same underflow.
	payloadDst.clear;
	frame = [0, 0, 0, 1, 0x08, 0, 0, 0, 1];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// PUSH_PROMISE PADDED with payloadLength == 0: same underflow.
	payloadDst.clear;
	frame = [0, 0, 0, 5, 0x08, 0, 0, 0, 1];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// HEADERS PRIORITY with payloadLength == 1: `sdep.fill(src)` consumed
	// 5 bytes from a 1-byte payload and `len -= 5` wrapped `len`.
	payloadDst.clear;
	frame = [0, 0, 1, 1, 0x20, 0, 0, 0, 1, 0x00];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// HEADERS PADDED + PRIORITY where the pad-length octet consumes the whole
	// payload: nothing remains for the 5-byte stream dependency, so the
	// `len -= 5` underflowed (here from an already-reduced `len`).
	payloadDst.clear;
	frame = [0, 0, 2, 1, 0x28, 0, 0, 0, 1, 0x01, 0x00];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// PUSH_PROMISE with payloadLength == 3, PADDED with padLength == 0: only
	// 2 bytes remain after padding, but the 4-byte promised stream id is
	// subtracted, wrapping `len`.
	payloadDst.clear;
	frame = [0, 0, 3, 5, 0x08, 0, 0, 0, 1, 0x00, 0, 0, 0, 2];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// DATA PADDED with padLength + 1 > payloadLength (non-empty frame): the
	// `padLength + 1 <= len` check must reject this up front (before the fix
	// this was only caught by the wrapped `src.length >= len` comparison of a
	// size_t.max `len` against a valid `src.length`).
	payloadDst.clear;
	frame = [0, 0, 2, 0, 0x08, 0, 0, 0, 1, 0x02, 0x00];
	assertThrown!HTTP2Exception(
		payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep));
	assert(payloadDst.data == []);

	// Boundary-valid DATA PADDED frame: padLength == payloadLength - 1, the
	// payload consists of the pad-length octet plus padding only. Regression
	// guard: this stays a valid (empty) payload, not a rejection.
	payloadDst.clear;
	frame = [0, 0, 2, 0, 0x08, 0, 0, 0, 1, 0x01, 0x00];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == []);

	// valid frames still decode unchanged:

	// DATA PADDED: pad-length octet 2, payload "abc", 2 padding octets.
	payloadDst.clear;
	frame = [0, 0, 6, 0, 0x08, 0, 0, 0, 1, 0x02, 0x61, 0x62, 0x63, 0, 0];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [0x61, 0x62, 0x63]); // "abc"

	// HEADERS PRIORITY: 5-byte stream dependency (stream 2, weight 5) plus a
	// 4-byte header block fragment.
	payloadDst.clear;
	sdep = HTTP2FrameStreamDependency.init;
	frame = [0, 0, 9, 1, 0x20, 0, 0, 0, 1, 0, 0, 0, 2, 0x05, 0x68, 0x69, 0x6a, 0x6b];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(sdep.streamId == 2 && sdep.weight == 5 && !sdep.exclusive);
	assert(payloadDst.data == [0x68, 0x69, 0x6a, 0x6b]); // "hijk"

	// HEADERS PADDED + PRIORITY with all fields present: pad-length octet 2,
	// stream dependency (stream 2, weight 5), 2-byte fragment, 2 padding octets.
	payloadDst.clear;
	sdep = HTTP2FrameStreamDependency.init;
	frame = [0, 0, 10, 1, 0x28, 0, 0, 0, 1, 0x02, 0, 0, 0, 2, 0x05, 0x78, 0x79, 0, 0];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(sdep.streamId == 2 && sdep.weight == 5);
	assert(payloadDst.data == [0x78, 0x79]); // "xy"

	// PUSH_PROMISE without padding: 4-byte promised stream id (stream 2) plus
	// a 4-byte header block fragment.
	payloadDst.clear;
	sdep = HTTP2FrameStreamDependency.init;
	frame = [0, 0, 8, 5, 0, 0, 0, 0, 5, 0, 0, 0, 2, 4, 4, 4, 4];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(sdep.streamId == 2);
	assert(payloadDst.data == [4, 4, 4, 4]);

	// PUSH_PROMISE PADDED, boundary-valid: pad-length octet 1, 4-byte promised
	// stream id (stream 2), 3-byte fragment, 1 padding octet.
	payloadDst.clear;
	sdep = HTTP2FrameStreamDependency.init;
	frame = [0, 0, 9, 5, 0x08, 0, 0, 0, 5, 0x01, 0, 0, 0, 2, 4, 4, 4, 0];
	payloadDst.unpackHTTP2Frame(frame, endStream, endHeaders, ack, sdep);
	assert(sdep.streamId == 2);
	assert(payloadDst.data == [4, 4, 4]);
}

unittest {
	import vibe.internal.array : FixedAppender;

	FixedAppender!(ubyte[], 4) payloadDst;
	bool endStream = false;
	bool endHeaders = false;
	bool ack = false;
	HTTP2FrameStreamDependency sdep;

	// DATA Frame
	ubyte[] data = [0, 0, 4, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [1, 1, 1, 1]);

	// HEADERS Frame
	payloadDst.clear;
	data = [0, 0, 4, 1, 0, 0, 0, 0, 2, 2, 2, 2, 2];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [2, 2, 2, 2]);

	// PRIORITY Frame
	payloadDst.clear;
	data = [0, 0, 5, 2, 0, 0, 0, 0, 3, 0, 0, 0, 2, 5];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == []);
	assert(sdep.weight == 5 && sdep.streamId == 2);

	// RST_STREAM Frame
	payloadDst.clear;
	data = [0, 0, 4, 3, 0, 0, 0, 0, 4, 4, 4, 4, 4];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [4, 4, 4, 4]);

	// SETTINGS Frame
	FixedAppender!(ubyte[], 6) settingsDst;
	data = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1, 2, 2, 2, 2];
	settingsDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(settingsDst.data == [0, 1, 2, 2, 2, 2]);

	// PUSH_PROMISE Frame
	payloadDst.clear;
	data = [0, 0, 8, 5, 0, 0, 0, 0, 5, 0, 0, 0, 2, 4, 4, 4, 4];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [4, 4, 4, 4]);
	assert(sdep.weight == 5 && sdep.streamId == 2);

	// PING Frame
	FixedAppender!(ubyte[], 8) pingDst;
	data = [0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 2, 4, 4, 4, 4];
	pingDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(pingDst.data == [0, 0, 0, 2, 4, 4, 4, 4]);

	// GOAWAY Frame
	pingDst.clear;
	data = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 4];
	pingDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(pingDst.data == [0, 0, 0, 2, 0, 0, 0, 4]);

	// WINDOW_UPDATE
	payloadDst.clear;
	data = [0, 0, 4, 8, 0, 0, 0, 0, 6, 1, 1, 1, 1];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [1, 1, 1, 1]);

	// CONTINUATION
	payloadDst.clear;
	data = [0, 0, 4, 9, 0, 0, 0, 0, 6, 2, 2, 2, 2];
	payloadDst.unpackHTTP2Frame(data, endStream, endHeaders, ack, sdep);
	assert(payloadDst.data == [2, 2, 2, 2]);
}

/*** FRAME BUILDING ***/

/// concatenates a Frame header with a Frame payload
void buildHTTP2Frame(R, H, T)(ref R dst, ref H header, ref T payload) @safe @nogc
	if (is(ElementType!R : ubyte) && is(ElementType!T : ubyte))
{
	// put header
	static if (is(H == HTTP2FrameHeader)) {
		assert(header.payloadLength == payload.length, "Invalid payload length");
		dst.serializeHTTP2FrameHeader(header);

	} else static if (is(ElementType!H : ubyte)) {
		auto len = header.takeExactly(3).fromBytes(3);
		assert(len == payload.length, "Invalid payload length");
		foreach (b; header)
			dst.put(b);
	}

	// put payload
	foreach (b; payload)
		dst.put(b);
}

/// ditto
/// @nogc-compatible if dst.put is @nogc
void buildHTTP2Frame(R, T)(ref R dst, T payload) @safe
{
	payload.copy(dst);
}

unittest {
	auto header = HTTP2FrameHeader(4, cast(HTTP2FrameType)1, 0, 5);
	ubyte[4] payload = [0, 1, 2, 3];
	ubyte[] bheader = [0, 0, 4, 1, 0, 0, 0, 0, 5];
	ubyte[13] expected = [0, 0, 4, 1, 0, 0, 0, 0, 5, 0, 1, 2, 3];

	BatchBuffer!(ubyte, 13) dst, ddst;
	dst.putN(13);
	ddst.putN(13);
	dst.buildHTTP2Frame(header, payload);
	ddst.buildHTTP2Frame(bheader, payload);

	assert(dst.peekDst == expected);
	assert(ddst.peekDst == expected);
}

/*** FRAME HEADER ***/
/// header packing
/// @nogc-compatible if dst.put is @nogc
void createHTTP2FrameHeader(R)(ref R dst, const uint len, const HTTP2FrameType type, const ubyte flags, const uint sid) @safe
{
	dst.serialize(HTTP2FrameHeader(len, type, flags, sid));
}

/// serializing
void serializeHTTP2FrameHeader(R)(ref R dst, HTTP2FrameHeader header) @safe @nogc
{
	dst.serialize(header);
}

/// unpacking
HTTP2FrameHeader unpackHTTP2FrameHeader(R)(scope ref R src) @safe @nogc
{
	scope header = HTTP2FrameHeader(src);
	return header;
}

/** Implement an HTTP/2 Frame header

	The header is a 9-bit ubyte[9] string
*/
struct HTTP2FrameHeader {
	private {
		//ubyte[3] m_length; 			// 24-bit frame payload length
		FixedAppender!(ubyte[], 3) m_length;
		HTTP2FrameType m_type; // frame type (stored as ubyte for serialization)
		ubyte m_flags; // frame flags
		//ubyte[4] m_streamId;  		// stream id, uint (stored as ubyte for serialization)
		FixedAppender!(ubyte[], 4) m_streamId;
	}

	this(const uint len, const HTTP2FrameType tp, const ubyte flg, const uint sid) @safe @nogc
	{
		assert(sid < (cast(ulong)1 << 32), "Invalid stream id");

		m_length.putBytes!3(len);
		m_type = tp;
		m_flags = flg;
		m_streamId.putBytes!4(sid & ((cast(ulong)1 << 32) - 1)); // reserved bit is 0
	}

	this(T)(ref T src) @safe @nogc if (is(ElementType!T : ubyte))
	{
		m_length.put(src.take(3));
		src.popFrontN(3);

		m_type = cast(HTTP2FrameType)src.front;
		src.popFront;
		m_flags = src.front;
		src.popFront;

		m_streamId.put(src.take(1).front & 127);
		src.popFront; // ignore reserved bit
		m_streamId.put(src.take(3));
		src.popFrontN(3);
	}

	@property HTTP2FrameType type() @safe @nogc
	{
		return m_type;
	}

	@property uint payloadLength() @safe @nogc
	{
		return m_length.data.fromBytes(3);
	}

	@property ubyte flags() @safe @nogc
	{
		return m_flags;
	}

	@property uint streamId() @safe @nogc
	{
		return m_streamId.data.fromBytes(4);
	}
}

/// convert 32-bit unsigned integer to N bytes (MSB first)
void putBytes(uint N, R)(ref R dst, const(ulong) src) @safe @nogc
{
	assert(src >= 0 && src < (cast(ulong)1 << N * 8), "Invalid frame payload length");
	static if (hasLength!R)
		assert(dst.length >= N);

	ubyte[N] buf;
	foreach (i, ref b; buf)
		b = cast(ubyte)(src >> 8 * (N - 1 - i)) & 0xff;

	static if (isArray!R) {
		dst.put(buf);
	} else {
		foreach (b; buf)
			dst.put(b);
	}
}

/// convert a N-bytes representation MSB->LSB to uint
uint fromBytes(R)(R src, uint n) @safe @nogc
{
	uint res = 0;
	static if (isArray!R) {
		foreach (i, b; src)
			res = res + (b << 8 * (n - 1 - i));
	} else {
		foreach (i, b; src.enumerate.retro)
			res = res + (b << 8 * i);
	}
	return res;
}

/// fill a buffer with fields from `header`
/// @nogc-compatible if dst.put is @nogc
private void serialize(R)(ref R dst, HTTP2FrameHeader header) @safe
	if (isOutputRange!(R, ubyte))
{
	static foreach (f; __traits(allMembers, HTTP2FrameHeader)) {
		static if (f != "__ctor" && f != "type"
			&& f != "payloadLength" && f != "flags" && f != "streamId") {
			static if (f == "m_length" || f == "m_streamId") {
				mixin("dst.put(header." ~ f ~ ".data);");
			} else static if (f == "m_type") {
				mixin("dst.put(cast(ubyte)header." ~ f ~ ");");
			} else {
				mixin("dst.put(header." ~ f ~ ");");
			}
		}
	}
}

unittest {
	import vibe.internal.array : FixedAppender;

	auto header = HTTP2FrameHeader(2, cast(HTTP2FrameType)1, 0, 5);
	ubyte[] expected = [0, 0, 2, 1, 0, 0, 0, 0, 5];
	FixedAppender!(ubyte[], 9) dst;
	// serialize to a ubyte[9] array
	serialize(dst, header);
	assert(dst.data == expected);

	// test utility functions
	FixedAppender!(ubyte[], 9) ddst;
	ddst.createHTTP2FrameHeader(2, cast(HTTP2FrameType)1, 0, 5);
	assert(dst.data == ddst.data);

	FixedAppender!(ubyte[], 9) dddst;
	dddst.serializeHTTP2FrameHeader(header);
	assert(dst.data == dddst.data);

	// test unpacking
	assert(header == unpackHTTP2FrameHeader(expected));

	assert(header.payloadLength == 2);
}
