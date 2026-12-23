import vibe.core.core;
import vibe.core.net;
import vibe.http.client;
import vibe.stream.operations : readAllUTF8, readLine;

import std.array : replicate;
import std.exception : assertThrown;

void main()
{
	size_t header_size;

	// the server is implemented manually to be independent of any server side limits
	auto listener = listenTCP(0, (conn) @safe nothrow {
		try {
			while (conn.readLine().length) {}
			conn.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\nX-Long: "
				~ "x".replicate(header_size) ~ "\r\n\r\nOK");
			conn.close();
		} catch (Exception e) assert(false, e.msg);
	}, "127.0.0.1");

	auto url = URL("http", "127.0.0.1", listener.bindAddress.port, InetPath("/"));

	void test(size_t size, const(HTTPClientSettings) settings)
	{
		header_size = size;
		requestHTTP(url, (scope req) {}, (scope res) {
			assert(res.statusCode == 200);
			assert(res.headers["X-Long"].length == size);
			assert(res.bodyReader.readAllUTF8() == "OK");
		}, settings);
	}

	runTask(() nothrow {
		scope (exit) exitEventLoop();
		try {
			// default limit
			test(5_000, new HTTPClientSettings);
			assertThrown(test(20_000, new HTTPClientSettings));

			// raised limit
			auto large = new HTTPClientSettings;
			large.maxResponseHeaderLineSize = 32_768;
			test(20_000, large);

			// lowered limit
			auto small = new HTTPClientSettings;
			small.maxResponseHeaderLineSize = 1_024;
			test(500, small);
			assertThrown(test(5_000, small));
		} catch (Exception e) assert(false, e.toString());
	});
	runApplication();
}
