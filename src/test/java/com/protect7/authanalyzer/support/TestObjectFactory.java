package com.protect7.authanalyzer.support;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;

/**
 * In-memory implementation of the Burp Montoya object factory used in unit
 * tests. Implements the subset of the factory actually exercised by the
 * production code; everything else throws
 * {@link UnsupportedOperationException}.
 */
public final class TestObjectFactory implements MontoyaObjectFactory {

	private static final Pattern REQUEST_LINE = Pattern.compile("^(\\S+)\\s+(\\S+)\\s+(HTTP/[\\d.]+)$");
	private static final Pattern RESPONSE_LINE = Pattern.compile("^(HTTP/[\\d.]+)\\s+(\\d{3})(?:\\s+(.*))?$");

	public static void install() {
		ObjectFactoryLocator.FACTORY = new TestObjectFactory();
	}

	// ================================================================
	// HttpService
	// ================================================================

	static final class TestHttpService implements HttpService {
		private final String host;
		private final int port;
		private final boolean secure;

		TestHttpService(String host, int port, boolean secure) {
			this.host = host;
			this.port = port;
			this.secure = secure;
		}

		@Override
		public String host() {
			return host;
		}
		@Override
		public int port() {
			return port;
		}
		@Override
		public boolean secure() {
			return secure;
		}
		@Override
		public String ipAddress() {
			return host;
		}
		@Override
		public String toString() {
			return host + ":" + port;
		}
	}

	@Override
	public HttpService httpService(String host) {
		return new TestHttpService(host, 80, false);
	}

	@Override
	public HttpService httpService(String host, boolean secure) {
		return new TestHttpService(host, secure ? 443 : 80, secure);
	}

	@Override
	public HttpService httpService(String host, int port, boolean secure) {
		return new TestHttpService(host, port, secure);
	}

	// ================================================================
	// HttpHeader
	// ================================================================

	static final class TestHttpHeader implements HttpHeader {
		private final String name;
		private final String value;

		TestHttpHeader(String name, String value) {
			this.name = name == null ? "" : name;
			this.value = value == null ? "" : value;
		}

		@Override
		public String name() {
			return name;
		}
		@Override
		public String value() {
			return value;
		}
		@Override
		public String toString() {
			return name + ": " + value;
		}
	}

	@Override
	public HttpHeader httpHeader(String name, String value) {
		return new TestHttpHeader(name, value);
	}

	@Override
	public HttpHeader httpHeader(String rawHeader) {
		int colon = rawHeader == null ? -1 : rawHeader.indexOf(':');
		if (colon == -1) {
			return new TestHttpHeader(rawHeader == null ? "" : rawHeader, "");
		}
		return new TestHttpHeader(rawHeader.substring(0, colon).trim(), rawHeader.substring(colon + 1).trim());
	}

	@Override
	public HttpHeader httpHeader(byte[] name, byte[] value) {
		return new TestHttpHeader(name == null ? "" : new String(name, StandardCharsets.UTF_8).trim(),
				value == null ? "" : new String(value, StandardCharsets.UTF_8).trim());
	}

	// ================================================================
	// HttpParameter / ParsedHttpParameter
	// ================================================================

	static final class TestHttpParameter implements ParsedHttpParameter {
		private final HttpParameterType type;
		private final String name;
		private final String value;

		TestHttpParameter(HttpParameterType type, String name, String value) {
			this.type = type;
			this.name = name == null ? "" : name;
			this.value = value == null ? "" : value;
		}

		@Override
		public HttpParameterType type() {
			return type;
		}
		@Override
		public String name() {
			return name;
		}
		@Override
		public String value() {
			return value;
		}
		@Override
		public Range nameOffsets() {
			return new TestRange(0, 0);
		}
		@Override
		public Range valueOffsets() {
			return new TestRange(0, 0);
		}
		@Override
		public String toString() {
			return name + "=" + value;
		}
	}

	@Override
	public HttpParameter parameter(String name, String value, HttpParameterType type) {
		return new TestHttpParameter(type, name, value);
	}

	@Override
	public HttpParameter urlParameter(String name, String value) {
		return new TestHttpParameter(HttpParameterType.URL, name, value);
	}

	@Override
	public HttpParameter bodyParameter(String name, String value) {
		return new TestHttpParameter(HttpParameterType.BODY, name, value);
	}

	@Override
	public HttpParameter cookieParameter(String name, String value) {
		return new TestHttpParameter(HttpParameterType.COOKIE, name, value);
	}

	// ================================================================
	// ByteArray
	// ================================================================

	static final class TestByteArray implements ByteArray {
		private byte[] bytes;

		TestByteArray(byte[] bytes) {
			this.bytes = bytes == null ? new byte[0] : java.util.Arrays.copyOf(bytes, bytes.length);
		}

		@Override
		public byte getByte(int i) {
			return bytes[i];
		}
		@Override
		public void setByte(int i, byte b) {
			bytes[i] = b;
		}
		@Override
		public void setByte(int i, int b) {
			bytes[i] = (byte) b;
		}
		@Override
		public void setBytes(int offset, byte... newBytes) {
			System.arraycopy(newBytes, 0, bytes, offset, Math.min(newBytes.length, bytes.length - offset));
		}
		@Override
		public void setBytes(int offset, int... newBytes) {
			for (int i = 0; i < newBytes.length && offset + i < bytes.length; i++) {
				bytes[offset + i] = (byte) newBytes[i];
			}
		}
		@Override
		public void setBytes(int offset, ByteArray other) {
			setBytes(offset, other.getBytes());
		}
		@Override
		public int length() {
			return bytes.length;
		}
		@Override
		public byte[] getBytes() {
			return java.util.Arrays.copyOf(bytes, bytes.length);
		}
		@Override
		public ByteArray subArray(int start, int end) {
			return new TestByteArray(java.util.Arrays.copyOfRange(bytes, start, end));
		}
		@Override
		public ByteArray subArray(Range range) {
			return subArray(range.startIndexInclusive(), range.endIndexExclusive());
		}
		@Override
		public ByteArray copy() {
			return new TestByteArray(bytes);
		}
		@Override
		public ByteArray copyToTempFile() {
			return copy();
		}
		@Override
		public int indexOf(ByteArray other) {
			byte[] o = other.getBytes();
			for (int i = 0; i <= bytes.length - o.length; i++) {
				boolean match = true;
				for (int j = 0; j < o.length; j++) {
					if (bytes[i + j] != o[j]) {
						match = false;
						break;
					}
				}
				if (match)
					return i;
			}
			return -1;
		}
		@Override
		public int indexOf(String value) {
			return indexOf(new TestByteArray(value.getBytes(StandardCharsets.UTF_8)));
		}
		@Override
		public int indexOf(ByteArray other, boolean matchCase) {
			return indexOf(other);
		}
		@Override
		public int indexOf(String value, boolean matchCase) {
			return indexOf(value);
		}
		@Override
		public int indexOf(ByteArray other, boolean matchCase, int fromIndex, int endIndex) {
			return indexOf(other);
		}
		@Override
		public int indexOf(String value, boolean matchCase, int fromIndex, int endIndex) {
			return indexOf(value);
		}
		@Override
		public int indexOf(java.util.regex.Pattern pattern) {
			return pattern.matcher(toString()).find() ? 0 : -1;
		}
		@Override
		public int indexOf(java.util.regex.Pattern pattern, int fromIndex, int endIndex) {
			return indexOf(pattern);
		}
		@Override
		public int countMatches(ByteArray other) {
			return indexOf(other) == -1 ? 0 : 1;
		}
		@Override
		public int countMatches(String value) {
			return countMatches(new TestByteArray(value.getBytes(StandardCharsets.UTF_8)));
		}
		@Override
		public int countMatches(ByteArray other, boolean matchCase) {
			return countMatches(other);
		}
		@Override
		public int countMatches(String value, boolean matchCase) {
			return countMatches(value);
		}
		@Override
		public int countMatches(ByteArray other, boolean matchCase, int fromIndex, int endIndex) {
			return countMatches(other);
		}
		@Override
		public int countMatches(String value, boolean matchCase, int fromIndex, int endIndex) {
			return countMatches(value);
		}
		@Override
		public int countMatches(java.util.regex.Pattern pattern) {
			return pattern.matcher(toString()).find() ? 1 : 0;
		}
		@Override
		public int countMatches(java.util.regex.Pattern pattern, int fromIndex, int endIndex) {
			return countMatches(pattern);
		}
		@Override
		public String toString() {
			return new String(bytes, StandardCharsets.UTF_8);
		}
		@Override
		public ByteArray withAppended(byte... newBytes) {
			byte[] merged = new byte[bytes.length + newBytes.length];
			System.arraycopy(bytes, 0, merged, 0, bytes.length);
			System.arraycopy(newBytes, 0, merged, bytes.length, newBytes.length);
			return new TestByteArray(merged);
		}
		@Override
		public ByteArray withAppended(int... newBytes) {
			byte[] merged = new byte[bytes.length + newBytes.length];
			System.arraycopy(bytes, 0, merged, 0, bytes.length);
			for (int i = 0; i < newBytes.length; i++)
				merged[bytes.length + i] = (byte) newBytes[i];
			return new TestByteArray(merged);
		}
		@Override
		public ByteArray withAppended(String newString) {
			return withAppended(newString.getBytes(StandardCharsets.UTF_8));
		}
		@Override
		public ByteArray withAppended(ByteArray newArray) {
			return withAppended(newArray.getBytes());
		}
		@Override
		public Iterator<Byte> iterator() {
			return new Iterator<Byte>() {
				private int index = 0;
				@Override
				public boolean hasNext() {
					return index < bytes.length;
				}
				@Override
				public Byte next() {
					return bytes[index++];
				}
			};
		}
	}

	@Override
	public ByteArray byteArrayOfLength(int length) {
		return new TestByteArray(new byte[Math.max(0, length)]);
	}

	@Override
	public ByteArray byteArray(byte[] bytes) {
		return new TestByteArray(bytes);
	}

	@Override
	public ByteArray byteArray(int[] values) {
		byte[] bytes = new byte[values.length];
		for (int i = 0; i < values.length; i++)
			bytes[i] = (byte) values[i];
		return new TestByteArray(bytes);
	}

	@Override
	public ByteArray byteArray(String string) {
		return new TestByteArray(string == null ? new byte[0] : string.getBytes(StandardCharsets.UTF_8));
	}

	// ================================================================
	// Range / Marker / Annotations
	// ================================================================

	static final class TestRange implements Range {
		private final int start;
		private final int end;

		TestRange(int start, int end) {
			this.start = start;
			this.end = end;
		}

		@Override
		public int startIndexInclusive() {
			return start;
		}
		@Override
		public int endIndexExclusive() {
			return end;
		}
		@Override
		public boolean contains(int index) {
			return index >= start && index < end;
		}
	}

	@Override
	public Range range(int startIndexInclusive, int endIndexExclusive) {
		return new TestRange(startIndexInclusive, endIndexExclusive);
	}

	static final class TestMarker implements Marker {
		private final Range range;

		TestMarker(Range range) {
			this.range = range;
		}

		@Override
		public Range range() {
			return range;
		}
	}

	@Override
	public Marker marker(Range range) {
		return new TestMarker(range);
	}

	@Override
	public Marker marker(int startIndexInclusive, int endIndexExclusive) {
		return new TestMarker(new TestRange(startIndexInclusive, endIndexExclusive));
	}

	static final class TestAnnotations implements Annotations {
		private String notes = "";
		private HighlightColor color = HighlightColor.NONE;

		TestAnnotations() {
		}
		TestAnnotations(String notes) {
			this.notes = notes == null ? "" : notes;
		}
		TestAnnotations(String notes, HighlightColor color) {
			this.notes = notes == null ? "" : notes;
			this.color = color == null ? HighlightColor.NONE : color;
		}

		@Override
		public String notes() {
			return notes;
		}
		@Override
		public boolean hasNotes() {
			return !notes.isEmpty();
		}
		@Override
		public boolean hasHighlightColor() {
			return color != HighlightColor.NONE;
		}
		@Override
		public void setNotes(String value) {
			this.notes = value == null ? "" : value;
		}
		@Override
		public HighlightColor highlightColor() {
			return color;
		}
		@Override
		public void setHighlightColor(HighlightColor value) {
			this.color = value == null ? HighlightColor.NONE : value;
		}
		@Override
		public Annotations withNotes(String value) {
			return new TestAnnotations(value, color);
		}
		@Override
		public Annotations withHighlightColor(HighlightColor value) {
			return new TestAnnotations(notes, value);
		}
	}

	@Override
	public Annotations annotations() {
		return new TestAnnotations();
	}

	@Override
	public Annotations annotations(String notes) {
		return new TestAnnotations(notes);
	}

	@Override
	public Annotations annotations(HighlightColor color) {
		TestAnnotations annotations = new TestAnnotations();
		annotations.setHighlightColor(color);
		return annotations;
	}

	@Override
	public Annotations annotations(String notes, HighlightColor color) {
		return new TestAnnotations(notes, color);
	}

	// ================================================================
	// HttpRequest
	// ================================================================

	static final class TestHttpRequest implements HttpRequest {
		private final HttpService service;
		private final String httpVersion;
		private String method;
		private String path;
		private final List<TestHttpHeader> headers;
		private String body;

		private TestHttpRequest(HttpService service, String method, String path, String httpVersion,
				List<TestHttpHeader> headers, String body) {
			this.service = service == null ? new TestHttpService("example.com", 80, false) : service;
			this.method = method == null ? "GET" : method;
			this.path = path == null ? "/" : path;
			this.httpVersion = httpVersion == null ? "HTTP/1.1" : httpVersion;
			this.headers = headers == null ? new ArrayList<>() : new ArrayList<>(headers);
			this.body = body == null ? "" : body;
		}

		static TestHttpRequest parse(HttpService service, String raw) {
			if (raw == null)
				raw = "";
			int split = raw.indexOf("\r\n\r\n");
			String head = split == -1 ? raw : raw.substring(0, split);
			String body = split == -1 ? "" : raw.substring(split + 4);

			String[] headLines = head.split("\r\n", -1);
			String method = "GET";
			String target = "/";
			String version = "HTTP/1.1";
			ParseResult result = headLines.length > 0 ? parseRequestLine(headLines[0].trim()) : null;
			if (result != null) {
				method = result.method;
				target = result.target;
				version = result.version;
			}

			List<TestHttpHeader> headers = new ArrayList<>();
			for (int i = 1; i < headLines.length; i++) {
				String line = headLines[i];
				if (line.trim().isEmpty())
					continue;
				int colon = line.indexOf(':');
				if (colon == -1)
					continue;
				headers.add(new TestHttpHeader(line.substring(0, colon).trim(), line.substring(colon + 1).trim()));
			}

			String path;
			if (target.startsWith("http://") || target.startsWith("https://")) {
				String rest = target.substring(target.indexOf("://") + 3);
				int slash = rest.indexOf('/');
				path = slash == -1 ? "/" : rest.substring(slash);
			} else if (target.startsWith("/")) {
				path = target;
			} else if (target.equals("*")) {
				path = "*";
			} else {
				path = "/";
			}
			if (path.isEmpty())
				path = "/";

			return new TestHttpRequest(service, method, path, version, headers, body);
		}

		private static class ParseResult {
			final String method;
			final String target;
			final String version;
			ParseResult(String method, String target, String version) {
				this.method = method;
				this.target = target;
				this.version = version;
			}
		}

		private static ParseResult parseRequestLine(String line) {
			Matcher matcher = REQUEST_LINE.matcher(line.trim());
			if (!matcher.matches())
				return null;
			return new ParseResult(matcher.group(1).toUpperCase(), matcher.group(2), matcher.group(3));
		}

		private String rawQueryString() {
			int qi = path.indexOf('?');
			return qi == -1 ? null : path.substring(qi + 1);
		}

		private String rawPathWithoutQuery() {
			int qi = path.indexOf('?');
			return qi == -1 ? path : path.substring(0, qi);
		}

		private String urlEncode(String s) {
			try {
				return java.net.URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8.toString());
			} catch (Exception e) {
				return s == null ? "" : s;
			}
		}

		private String urlDecode(String s) {
			try {
				return URLDecoder.decode(s == null ? "" : s, StandardCharsets.UTF_8.toString());
			} catch (Exception e) {
				return s == null ? "" : s;
			}
		}

		private List<ParsedHttpParameter> currentParameters() {
			List<ParsedHttpParameter> params = new ArrayList<>();
			String query = rawQueryString();
			if (query != null && !query.isEmpty()) {
				for (String part : query.split("&")) {
					if (part.isEmpty())
						continue;
					String[] kv = part.split("=", 2);
					params.add(new TestHttpParameter(HttpParameterType.URL, urlDecode(kv[0]),
							kv.length > 1 ? urlDecode(kv[1]) : ""));
				}
			}
			if (contentType() == ContentType.URL_ENCODED || contentType() == ContentType.MULTIPART) {
				if (body != null && !body.isEmpty()) {
					for (String part : body.split("&")) {
						if (part.isEmpty())
							continue;
						String[] kv = part.split("=", 2);
						params.add(new TestHttpParameter(HttpParameterType.BODY, urlDecode(kv[0]),
								kv.length > 1 ? urlDecode(kv[1]) : ""));
					}
				}
			}
			String cookieHeader = headerValue("Cookie");
			if (cookieHeader != null && !cookieHeader.isEmpty()) {
				for (String part : cookieHeader.split(";")) {
					String trimmed = part.trim();
					if (trimmed.isEmpty())
						continue;
					String[] kv = trimmed.split("=", 2);
					params.add(new TestHttpParameter(HttpParameterType.COOKIE, urlDecode(kv[0]),
							kv.length > 1 ? urlDecode(kv[1]) : ""));
				}
			}
			if (contentType() == ContentType.JSON && body != null && !body.isEmpty()) {
				try {
					com.google.gson.JsonElement el = com.google.gson.JsonParser.parseString(body);
					if (el != null && el.isJsonObject()) {
						for (Map.Entry<String, com.google.gson.JsonElement> entry : el.getAsJsonObject().entrySet()) {
							if (entry.getValue().isJsonPrimitive()) {
								params.add(new TestHttpParameter(HttpParameterType.JSON, entry.getKey(),
										entry.getValue().getAsString()));
							}
						}
					}
				} catch (Exception ignored) {
					// JSON that does not parse is tolerated; no JSON parameters are reported
				}
			}
			return params;
		}

		private TestHttpRequest cloneRequest(String newMethod, String newPath, List<TestHttpHeader> newHeaders,
				String newBody) {
			TestHttpRequest copy = new TestHttpRequest(service, newMethod, newPath, httpVersion, newHeaders, newBody);
			return copy;
		}

		private TestHttpRequest rebuildWithParams(List<ParsedHttpParameter> params) {
			String pathWithoutQuery = rawPathWithoutQuery();
			List<String> queryParts = new ArrayList<>();
			StringBuilder bodyBuilder = new StringBuilder();
			StringBuilder cookieValue = new StringBuilder();
			List<ParsedHttpParameter> jsonParams = new ArrayList<>();

			for (ParsedHttpParameter param : params) {
				switch (param.type()) {
					case URL :
						queryParts.add(urlEncode(param.name()) + "=" + urlEncode(param.value()));
						break;
					case BODY :
						if (bodyBuilder.length() > 0)
							bodyBuilder.append("&");
						bodyBuilder.append(urlEncode(param.name()) + "=" + urlEncode(param.value()));
						break;
					case COOKIE :
						if (cookieValue.length() > 0)
							cookieValue.append("; ");
						cookieValue.append(param.name() + "=" + param.value());
						break;
					case JSON :
						jsonParams.add(param);
						break;
					default :
						// XML/XML_ATTRIBUTE/MULTIPART_ATTRIBUTE are not supported by the test factory
				}
			}

			List<TestHttpHeader> newHeaders = new ArrayList<>();
			for (TestHttpHeader header : headers) {
				if (header.name().equalsIgnoreCase("Cookie") || header.name().equalsIgnoreCase("Content-Length"))
					continue;
				newHeaders.add(header);
			}

			String rebuiltBody = body;
			if (contentType() == ContentType.JSON) {
				try {
					com.google.gson.JsonObject obj;
					try {
						obj = body == null || body.isEmpty()
								? new com.google.gson.JsonObject()
								: com.google.gson.JsonParser.parseString(body).getAsJsonObject();
					} catch (Exception e) {
						obj = new com.google.gson.JsonObject();
					}
					for (ParsedHttpParameter param : jsonParams) {
						obj.addProperty(param.name(), param.value());
					}
					rebuiltBody = obj.toString();
				} catch (Exception e) {
					rebuiltBody = body;
				}
			} else if (contentType() == ContentType.URL_ENCODED || contentType() == ContentType.MULTIPART) {
				rebuiltBody = bodyBuilder.length() == 0 ? "" : bodyBuilder.toString();
			}

			String newPath = pathWithoutQuery;
			if (!queryParts.isEmpty()) {
				newPath = pathWithoutQuery + "?" + String.join("&", queryParts);
			}

			TestHttpRequest copy = new TestHttpRequest(service, method, newPath, httpVersion, newHeaders, rebuiltBody);
			if (cookieValue.length() > 0) {
				copy.headers.add(new TestHttpHeader("Cookie", cookieValue.toString()));
			}
			int length = rebuiltBody == null ? 0 : rebuiltBody.getBytes(StandardCharsets.UTF_8).length;
			copy.headers.add(new TestHttpHeader("Content-Length", String.valueOf(length)));
			return copy;
		}

		private TestHttpRequest addParameter(HttpParameter parameter) {
			List<ParsedHttpParameter> params = currentParameters();
			params.add(new TestHttpParameter(parameter.type(), parameter.name(), parameter.value()));
			return rebuildWithParams(params);
		}

		private TestHttpRequest removeParameter(HttpParameter parameter) {
			List<ParsedHttpParameter> params = new ArrayList<>();
			for (ParsedHttpParameter existing : currentParameters()) {
				if (existing.name().equals(parameter.name()) && existing.type() == parameter.type())
					continue;
				params.add(existing);
			}
			return rebuildWithParams(params);
		}

		private TestHttpRequest updateParameter(HttpParameter parameter) {
			List<ParsedHttpParameter> params = new ArrayList<>();
			boolean replaced = false;
			for (ParsedHttpParameter existing : currentParameters()) {
				if (existing.name().equals(parameter.name()) && existing.type() == parameter.type()) {
					params.add(new TestHttpParameter(parameter.type(), parameter.name(), parameter.value()));
					replaced = true;
				} else {
					params.add(existing);
				}
			}
			if (!replaced) {
				params.add(new TestHttpParameter(parameter.type(), parameter.name(), parameter.value()));
			}
			return rebuildWithParams(params);
		}

		private TestHttpRequest updatedWithBody(String newBody) {
			TestHttpRequest copy = new TestHttpRequest(service, method, path, httpVersion, headers, body);
			copy.body = newBody == null ? "" : newBody;
			for (int i = 0; i < copy.headers.size(); i++) {
				if (copy.headers.get(i).name().equalsIgnoreCase("Content-Length")) {
					copy.headers.set(i, new TestHttpHeader("Content-Length",
							String.valueOf(copy.body.getBytes(StandardCharsets.UTF_8).length)));
					break;
				}
			}
			return copy;
		}

		// ---- HttpRequest API ----

		@Override
		public HttpService httpService() {
			return service;
		}
		@Override
		public boolean isInScope() {
			return true;
		}
		@Override
		public String url() {
			String scheme = service.secure() ? "https" : "http";
			String port = (service.secure() && service.port() == 443) || (!service.secure() && service.port() == 80)
					? ""
					: ":" + service.port();
			return scheme + "://" + service.host() + port + path;
		}
		@Override
		public String method() {
			return method;
		}
		@Override
		public String path() {
			return path;
		}
		@Override
		public String query() {
			int qi = path.indexOf('?');
			return qi == -1 ? null : path.substring(qi + 1);
		}
		@Override
		public String pathWithoutQuery() {
			int qi = path.indexOf('?');
			return qi == -1 ? path : path.substring(0, qi);
		}
		@Override
		public String fileExtension() {
			String pathValue = pathWithoutQuery();
			int slash = pathValue.lastIndexOf('/');
			String fileName = slash == -1 ? pathValue : pathValue.substring(slash + 1);
			int dot = fileName.lastIndexOf('.');
			return dot == -1 ? "" : fileName.substring(dot + 1);
		}
		@Override
		public ContentType contentType() {
			String header = headerValue("Content-Type");
			if (header == null)
				return ContentType.NONE;
			String lower = header.toLowerCase();
			if (lower.contains("json"))
				return ContentType.JSON;
			if (lower.contains("multipart"))
				return ContentType.MULTIPART;
			if (lower.contains("x-www-form-urlencoded"))
				return ContentType.URL_ENCODED;
			if (lower.contains("xml"))
				return ContentType.XML;
			return ContentType.UNKNOWN;
		}
		@Override
		public List<ParsedHttpParameter> parameters() {
			return currentParameters();
		}
		@Override
		public List<ParsedHttpParameter> parameters(HttpParameterType type) {
			List<ParsedHttpParameter> result = new ArrayList<>();
			for (ParsedHttpParameter parameter : currentParameters()) {
				if (parameter.type() == type)
					result.add(parameter);
			}
			return result;
		}
		@Override
		public boolean hasParameters() {
			return !currentParameters().isEmpty();
		}
		@Override
		public boolean hasParameters(HttpParameterType type) {
			return !parameters(type).isEmpty();
		}
		@Override
		public ParsedHttpParameter parameter(String name, HttpParameterType type) {
			return null;
		}
		@Override
		public String parameterValue(String name, HttpParameterType type) {
			return null;
		}
		@Override
		public ParsedHttpParameter parameter(String name) {
			return null;
		}
		@Override
		public String parameterValue(String name) {
			return null;
		}
		@Override
		public boolean hasParameter(String name, HttpParameterType type) {
			return false;
		}
		@Override
		public boolean hasParameter(HttpParameter parameter) {
			return false;
		}
		@Override
		public boolean hasHeader(HttpHeader header) {
			return hasHeader(header == null ? "" : header.name());
		}
		@Override
		public boolean hasHeader(String name) {
			for (TestHttpHeader header : headers) {
				if (header.name().equalsIgnoreCase(name == null ? "" : name))
					return true;
			}
			return false;
		}
		@Override
		public boolean hasHeader(String name, String value) {
			String v = headerValue(name);
			return v != null && v.equalsIgnoreCase(value == null ? "" : value);
		}
		@Override
		public HttpHeader header(String name) {
			for (TestHttpHeader header : headers) {
				if (header.name().equalsIgnoreCase(name == null ? "" : name))
					return header;
			}
			return null;
		}
		@Override
		public String headerValue(String name) {
			HttpHeader header = header(name);
			return header == null ? null : header.value();
		}
		@Override
		public List<HttpHeader> headers() {
			return new ArrayList<>(headers);
		}
		@Override
		public String httpVersion() {
			return httpVersion;
		}
		@Override
		public int bodyOffset() {
			int headerLength = 0;
			for (TestHttpHeader header : headers) {
				headerLength += header.name().length() + 2 + header.value().length() + 2;
			}
			int requestLineLength = method.length() + 1 + path.length() + 1 + httpVersion.length() + 2;
			return requestLineLength + headerLength + 2;
		}
		@Override
		public ByteArray body() {
			return new TestByteArray(body.getBytes(StandardCharsets.UTF_8));
		}
		@Override
		public String bodyToString() {
			return body;
		}
		@Override
		public List<Marker> markers() {
			return new ArrayList<Marker>();
		}
		@Override
		public boolean contains(String value, boolean matchCase) {
			String haystack = bodyToString();
			String needle = value == null ? "" : value;
			if (!matchCase)
				return haystack.toLowerCase().contains(needle.toLowerCase());
			return haystack.contains(needle);
		}
		@Override
		public boolean contains(java.util.regex.Pattern pattern) {
			return pattern != null && pattern.matcher(bodyToString()).find();
		}
		@Override
		public ByteArray toByteArray() {
			return new TestByteArray(toString().getBytes(StandardCharsets.UTF_8));
		}
		@Override
		public String toString() {
			StringBuilder sb = new StringBuilder();
			sb.append(method).append(' ').append(path).append(' ').append(httpVersion).append("\r\n");
			for (TestHttpHeader header : headers) {
				sb.append(header.name()).append(": ").append(header.value()).append("\r\n");
			}
			sb.append("\r\n").append(body);
			return sb.toString();
		}
		@Override
		public HttpRequest copyToTempFile() {
			return this;
		}
		@Override
		public HttpRequest withService(HttpService newService) {
			return new TestHttpRequest(newService, method, path, httpVersion, headers, body);
		}
		@Override
		public HttpRequest withPath(String newPath) {
			return new TestHttpRequest(service, method, newPath, httpVersion, headers, body);
		}
		@Override
		public HttpRequest withMethod(String newMethod) {
			return new TestHttpRequest(service, newMethod, path, httpVersion, headers, body);
		}
		@Override
		public HttpRequest withHeader(HttpHeader header) {
			return withUpdatedHeader(header == null ? "" : header.name(), header == null ? "" : header.value());
		}
		@Override
		public HttpRequest withHeader(String name, String value) {
			return withUpdatedHeader(name, value);
		}
		@Override
		public HttpRequest withParameter(HttpParameter parameter) {
			return addParameter(parameter);
		}
		@Override
		public HttpRequest withAddedParameters(List<? extends HttpParameter> parameters) {
			TestHttpRequest copy = this;
			for (HttpParameter parameter : parameters) {
				copy = copy.addParameter(parameter);
			}
			return copy;
		}
		@Override
		public HttpRequest withAddedParameters(HttpParameter... parameters) {
			return withAddedParameters(new ArrayList<HttpParameter>(java.util.Arrays.asList(parameters)));
		}
		@Override
		public HttpRequest withRemovedParameters(List<? extends HttpParameter> parameters) {
			TestHttpRequest copy = this;
			for (HttpParameter parameter : parameters) {
				copy = copy.removeParameter(parameter);
			}
			return copy;
		}
		@Override
		public HttpRequest withRemovedParameters(HttpParameter... parameters) {
			return withRemovedParameters(new ArrayList<HttpParameter>(java.util.Arrays.asList(parameters)));
		}
		@Override
		public HttpRequest withUpdatedParameters(List<? extends HttpParameter> parameters) {
			TestHttpRequest copy = this;
			for (HttpParameter parameter : parameters) {
				copy = copy.updateParameter(parameter);
			}
			return copy;
		}
		@Override
		public HttpRequest withUpdatedParameters(HttpParameter... parameters) {
			return withUpdatedParameters(new ArrayList<HttpParameter>(java.util.Arrays.asList(parameters)));
		}
		@Override
		public HttpRequest withTransformationApplied(
				burp.api.montoya.http.message.requests.HttpTransformation transformation) {
			throw new UnsupportedOperationException();
		}
		@Override
		public HttpRequest withBody(String newBody) {
			return updatedWithBody(newBody);
		}
		@Override
		public HttpRequest withBody(ByteArray newBody) {
			return withBody(newBody == null ? "" : new String(newBody.getBytes(), StandardCharsets.UTF_8));
		}
		@Override
		public HttpRequest withAddedHeader(String name, String value) {
			List<TestHttpHeader> newHeaders = new ArrayList<>(headers);
			newHeaders.add(new TestHttpHeader(name, value));
			return new TestHttpRequest(service, method, path, httpVersion, newHeaders, body);
		}
		@Override
		public HttpRequest withAddedHeader(HttpHeader header) {
			List<TestHttpHeader> newHeaders = new ArrayList<>(headers);
			newHeaders
					.add(new TestHttpHeader(header == null ? "" : header.name(), header == null ? "" : header.value()));
			return new TestHttpRequest(service, method, path, httpVersion, newHeaders, body);
		}
		@Override
		public HttpRequest withAddedHeaders(List<? extends HttpHeader> newHeaders) {
			List<TestHttpHeader> merged = new ArrayList<>(headers);
			for (HttpHeader header : newHeaders) {
				merged.add(
						new TestHttpHeader(header == null ? "" : header.name(), header == null ? "" : header.value()));
			}
			return new TestHttpRequest(service, method, path, httpVersion, merged, body);
		}
		@Override
		public HttpRequest withAddedHeaders(HttpHeader... newHeaders) {
			return withAddedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(newHeaders)));
		}
		@Override
		public HttpRequest withUpdatedHeader(String name, String value) {
			List<TestHttpHeader> merged = new ArrayList<>();
			boolean replaced = false;
			for (TestHttpHeader existing : headers) {
				if (existing.name().equalsIgnoreCase(name == null ? "" : name)) {
					merged.add(new TestHttpHeader(existing.name(), value == null ? "" : value));
					replaced = true;
				} else {
					merged.add(existing);
				}
			}
			if (!replaced)
				merged.add(new TestHttpHeader(name, value == null ? "" : value));
			return new TestHttpRequest(service, method, path, httpVersion, merged, body);
		}
		@Override
		public HttpRequest withUpdatedHeader(HttpHeader header) {
			return withUpdatedHeader(header == null ? "" : header.name(), header == null ? "" : header.value());
		}
		@Override
		public HttpRequest withUpdatedHeaders(List<? extends HttpHeader> newHeaders) {
			TestHttpRequest copy = this;
			for (HttpHeader header : newHeaders) {
				copy = (TestHttpRequest) copy.withUpdatedHeader(header);
			}
			return copy;
		}
		@Override
		public HttpRequest withUpdatedHeaders(HttpHeader... newHeaders) {
			return withUpdatedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(newHeaders)));
		}
		@Override
		public HttpRequest withRemovedHeader(String name) {
			List<TestHttpHeader> remaining = new ArrayList<>();
			for (TestHttpHeader header : headers) {
				if (!header.name().equalsIgnoreCase(name == null ? "" : name))
					remaining.add(header);
			}
			return new TestHttpRequest(service, method, path, httpVersion, remaining, body);
		}
		@Override
		public HttpRequest withRemovedHeader(HttpHeader header) {
			return withRemovedHeader(header == null ? "" : header.name());
		}
		@Override
		public HttpRequest withRemovedHeaders(List<? extends HttpHeader> headersToRemove) {
			TestHttpRequest copy = this;
			for (HttpHeader header : headersToRemove) {
				copy = (TestHttpRequest) copy.withRemovedHeader(header == null ? "" : header.name());
			}
			return copy;
		}
		@Override
		public HttpRequest withRemovedHeaders(HttpHeader... headersToRemove) {
			return withRemovedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(headersToRemove)));
		}
		@Override
		public HttpRequest withMarkers(List<Marker> markersToSet) {
			return new TestHttpRequest(service, method, path, httpVersion, headers, body);
		}
		@Override
		public HttpRequest withMarkers(Marker... markersToSet) {
			return withMarkers(new ArrayList<Marker>(java.util.Arrays.asList(markersToSet)));
		}
		@Override
		public HttpRequest withDefaultHeaders() {
			return new TestHttpRequest(service, method, path, httpVersion, headers, body);
		}
	}

	// ================================================================
	// HttpResponse
	// ================================================================

	static final class TestHttpResponse implements HttpResponse {
		private final String httpVersion;
		private final short statusCode;
		private final String reasonPhrase;
		private final List<TestHttpHeader> headers;
		private final int bodyOffset;
		private final String body;

		private TestHttpResponse(String httpVersion, short statusCode, String reasonPhrase,
				List<TestHttpHeader> headers, int bodyOffset, String body) {
			this.httpVersion = httpVersion == null ? "HTTP/1.1" : httpVersion;
			this.statusCode = statusCode;
			this.reasonPhrase = reasonPhrase == null ? "" : reasonPhrase;
			this.headers = headers == null ? new ArrayList<>() : new ArrayList<>(headers);
			this.bodyOffset = bodyOffset;
			this.body = body == null ? "" : body;
		}

		static TestHttpResponse parse(String raw) {
			if (raw == null)
				raw = "";
			int split = raw.indexOf("\r\n\r\n");
			String head = split == -1 ? raw : raw.substring(0, split);
			String body = split == -1 ? "" : raw.substring(split + 4);
			String[] headLines = head.split("\r\n", -1);

			String version = "HTTP/1.1";
			short statusCode = 200;
			String reason = "OK";
			Matcher matcher = RESPONSE_LINE.matcher(headLines.length > 0 ? headLines[0].trim() : "");
			if (matcher.matches()) {
				version = matcher.group(1);
				try {
					statusCode = Short.parseShort(matcher.group(2));
				} catch (Exception ignored) {
				}
				reason = matcher.group(3) == null ? "" : matcher.group(3).trim();
			}

			List<TestHttpHeader> headers = new ArrayList<>();
			for (int i = 1; i < headLines.length; i++) {
				String line = headLines[i];
				if (line.trim().isEmpty())
					continue;
				int colon = line.indexOf(':');
				if (colon == -1)
					continue;
				headers.add(new TestHttpHeader(line.substring(0, colon).trim(), line.substring(colon + 1).trim()));
			}
			int offset = head == null ? 0 : head.getBytes(StandardCharsets.UTF_8).length + 2;
			return new TestHttpResponse(version, statusCode, reason, headers, offset, body);
		}

		private TestHttpResponse copyWith(short code, String reason, String version, List<TestHttpHeader> headers,
				String body) {
			return new TestHttpResponse(version, code, reason, headers, bodyOffset, body);
		}

		@Override
		public short statusCode() {
			return statusCode;
		}
		@Override
		public String reasonPhrase() {
			return reasonPhrase;
		}
		@Override
		public boolean isStatusCodeClass(burp.api.montoya.http.message.StatusCodeClass statusClass) {
			return false;
		}
		@Override
		public List<Cookie> cookies() {
			List<Cookie> result = new ArrayList<>();
			for (TestHttpHeader header : headers) {
				if (!header.name().equalsIgnoreCase("Set-Cookie"))
					continue;
				for (String part : header.value().split(";")) {
					String trimmed = part.trim();
					if (trimmed.isEmpty())
						continue;
					int eq = trimmed.indexOf('=');
					if (eq == -1)
						continue;
					String name = trimmed.substring(0, eq).trim();
					String value = trimmed.substring(eq + 1).trim();
					result.add(new TestCookie(name, value));
				}
			}
			return result;
		}

		@Override
		public Cookie cookie(String name) {
			for (Cookie cookie : cookies()) {
				if (cookie.name().equalsIgnoreCase(name == null ? "" : name))
					return cookie;
			}
			return null;
		}

		@Override
		public String cookieValue(String name) {
			Cookie cookie = cookie(name);
			return cookie == null ? null : cookie.value();
		}

		@Override
		public boolean hasCookie(String name) {
			return cookie(name) != null;
		}

		@Override
		public boolean hasCookie(Cookie cookie) {
			return cookie(cookie == null ? "" : cookie.name()) != null;
		}

		@Override
		public MimeType mimeType() {
			return inferredMimeType();
		}

		@Override
		public MimeType statedMimeType() {
			String header = headerValue("Content-Type");
			if (header == null)
				return MimeType.NONE;
			return mimeFrom(header);
		}

		@Override
		public MimeType inferredMimeType() {
			return statedMimeType();
		}

		@Override
		public List<burp.api.montoya.http.message.responses.analysis.KeywordCount> keywordCounts(String... keywords) {
			return new ArrayList<>();
		}

		@Override
		public List<burp.api.montoya.http.message.responses.analysis.Attribute> attributes(
				burp.api.montoya.http.message.responses.analysis.AttributeType... types) {
			return new ArrayList<>();
		}

		private MimeType mimeFrom(String contentType) {
			String lower = contentType == null ? "" : contentType.toLowerCase();
			if (lower.contains("application/json") || lower.contains("application/ld+json") || lower.contains("json"))
				return MimeType.JSON;
			if (lower.contains("text/html") || lower.contains("application/xhtml"))
				return MimeType.HTML;
			if (lower.contains("text/css"))
				return MimeType.CSS;
			if (lower.contains("javascript") || lower.contains("script"))
				return MimeType.SCRIPT;
			if (lower.contains("xml"))
				return MimeType.XML;
			if (lower.contains("text/plain") || lower.contains("text/"))
				return MimeType.PLAIN_TEXT;
			if (lower.contains("image/jpeg") || lower.contains("image/jpg"))
				return MimeType.IMAGE_JPEG;
			if (lower.contains("image/png"))
				return MimeType.IMAGE_PNG;
			if (lower.contains("image/gif"))
				return MimeType.IMAGE_GIF;
			if (lower.contains("image/svg"))
				return MimeType.IMAGE_SVG_XML;
			if (lower.contains("image/bmp"))
				return MimeType.IMAGE_BMP;
			if (lower.contains("image/tiff"))
				return MimeType.IMAGE_TIFF;
			if (lower.contains("woff"))
				return MimeType.FONT_WOFF;
			return MimeType.NONE;
		}

		@Override
		public boolean hasHeader(HttpHeader header) {
			return hasHeader(header == null ? "" : header.name());
		}
		@Override
		public boolean hasHeader(String name) {
			for (TestHttpHeader header : headers) {
				if (header.name().equalsIgnoreCase(name == null ? "" : name))
					return true;
			}
			return false;
		}
		@Override
		public boolean hasHeader(String name, String value) {
			String v = headerValue(name);
			return v != null && v.equalsIgnoreCase(value == null ? "" : value);
		}
		@Override
		public HttpHeader header(String name) {
			for (TestHttpHeader header : headers) {
				if (header.name().equalsIgnoreCase(name == null ? "" : name))
					return header;
			}
			return null;
		}
		@Override
		public String headerValue(String name) {
			HttpHeader header = header(name);
			return header == null ? null : header.value();
		}
		@Override
		public List<HttpHeader> headers() {
			return new ArrayList<>(headers);
		}
		@Override
		public String httpVersion() {
			return httpVersion;
		}
		@Override
		public int bodyOffset() {
			return bodyOffset;
		}
		@Override
		public ByteArray body() {
			return new TestByteArray(body.getBytes(StandardCharsets.UTF_8));
		}
		@Override
		public String bodyToString() {
			return body;
		}
		@Override
		public List<Marker> markers() {
			return new ArrayList<Marker>();
		}
		@Override
		public boolean contains(String value, boolean matchCase) {
			String haystack = bodyToString();
			String needle = value == null ? "" : value;
			if (!matchCase)
				return haystack.toLowerCase().contains(needle.toLowerCase());
			return haystack.contains(needle);
		}
		@Override
		public boolean contains(java.util.regex.Pattern pattern) {
			return pattern != null && pattern.matcher(bodyToString()).find();
		}
		@Override
		public ByteArray toByteArray() {
			return new TestByteArray(toString().getBytes(StandardCharsets.UTF_8));
		}
		@Override
		public String toString() {
			StringBuilder sb = new StringBuilder();
			sb.append(httpVersion).append(' ').append(statusCode).append(" ")
					.append(reasonPhrase == null ? "" : reasonPhrase);
			for (TestHttpHeader header : headers) {
				sb.append("\r\n").append(header.name()).append(": ").append(header.value());
			}
			sb.append("\r\n\r\n").append(body);
			return sb.toString();
		}
		@Override
		public HttpResponse copyToTempFile() {
			return this;
		}
		@Override
		public HttpResponse withStatusCode(short code) {
			return new TestHttpResponse(httpVersion, code, reasonPhrase, headers, bodyOffset, body);
		}
		@Override
		public HttpResponse withReasonPhrase(String reason) {
			return new TestHttpResponse(httpVersion, statusCode, reason, headers, bodyOffset, body);
		}
		@Override
		public HttpResponse withHttpVersion(String version) {
			return new TestHttpResponse(version, statusCode, reasonPhrase, headers, bodyOffset, body);
		}
		@Override
		public HttpResponse withBody(String newBody) {
			return new TestHttpResponse(httpVersion, statusCode, reasonPhrase, headers, bodyOffset,
					newBody == null ? "" : newBody);
		}
		@Override
		public HttpResponse withBody(ByteArray newBody) {
			return withBody(newBody == null ? "" : new String(newBody.getBytes(), StandardCharsets.UTF_8));
		}
		@Override
		public HttpResponse withAddedHeader(HttpHeader header) {
			List<TestHttpHeader> newHeaders = new ArrayList<>(headers);
			newHeaders
					.add(new TestHttpHeader(header == null ? "" : header.name(), header == null ? "" : header.value()));
			return new TestHttpResponse(httpVersion, statusCode, reasonPhrase, newHeaders, bodyOffset, body);
		}
		@Override
		public HttpResponse withAddedHeader(String name, String value) {
			return withAddedHeader(new TestHttpHeader(name, value));
		}
		@Override
		public HttpResponse withAddedHeaders(List<? extends HttpHeader> newHeaders) {
			List<TestHttpHeader> merged = new ArrayList<>(headers);
			for (HttpHeader header : newHeaders) {
				merged.add(
						new TestHttpHeader(header == null ? "" : header.name(), header == null ? "" : header.value()));
			}
			return new TestHttpResponse(httpVersion, statusCode, reasonPhrase, merged, bodyOffset, body);
		}
		@Override
		public HttpResponse withAddedHeaders(HttpHeader... newHeaders) {
			return withAddedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(newHeaders)));
		}
		@Override
		public HttpResponse withUpdatedHeader(HttpHeader header) {
			List<TestHttpHeader> merged = new ArrayList<>();
			boolean replaced = false;
			for (TestHttpHeader existing : headers) {
				if (existing.name().equalsIgnoreCase(header == null ? "" : header.name())) {
					merged.add(new TestHttpHeader(existing.name(), header == null ? "" : header.value()));
					replaced = true;
				} else {
					merged.add(existing);
				}
			}
			if (!replaced)
				merged.add(
						new TestHttpHeader(header == null ? "" : header.name(), header == null ? "" : header.value()));
			return new TestHttpResponse(httpVersion, statusCode, reasonPhrase, merged, bodyOffset, body);
		}
		@Override
		public HttpResponse withUpdatedHeader(String name, String value) {
			return withUpdatedHeader(new TestHttpHeader(name, value));
		}
		@Override
		public HttpResponse withUpdatedHeaders(List<? extends HttpHeader> newHeaders) {
			TestHttpResponse copy = this;
			for (HttpHeader header : newHeaders) {
				copy = (TestHttpResponse) copy.withUpdatedHeader(header);
			}
			return copy;
		}
		@Override
		public HttpResponse withUpdatedHeaders(HttpHeader... newHeaders) {
			return withUpdatedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(newHeaders)));
		}
		@Override
		public HttpResponse withRemovedHeader(HttpHeader header) {
			return withRemovedHeader(header == null ? "" : header.name());
		}
		@Override
		public HttpResponse withRemovedHeader(String name) {
			List<TestHttpHeader> remaining = new ArrayList<>();
			for (TestHttpHeader header : headers) {
				if (!header.name().equalsIgnoreCase(name == null ? "" : name))
					remaining.add(header);
			}
			return new TestHttpResponse(httpVersion, statusCode, reasonPhrase, remaining, bodyOffset, body);
		}
		@Override
		public HttpResponse withRemovedHeaders(List<? extends HttpHeader> headersToRemove) {
			TestHttpResponse copy = this;
			for (HttpHeader header : headersToRemove) {
				copy = (TestHttpResponse) copy.withRemovedHeader(header == null ? "" : header.name());
			}
			return copy;
		}
		@Override
		public HttpResponse withRemovedHeaders(HttpHeader... headersToRemove) {
			return withRemovedHeaders(new ArrayList<HttpHeader>(java.util.Arrays.asList(headersToRemove)));
		}
		@Override
		public HttpResponse withMarkers(List<Marker> markersToSet) {
			return this;
		}
		@Override
		public HttpResponse withMarkers(Marker... markersToSet) {
			return this;
		}
	}

	// ================================================================
	// Cookie helper
	// ================================================================

	static final class TestCookie implements Cookie {
		private final String name;
		private final String value;

		TestCookie(String name, String value) {
			this.name = name;
			this.value = value;
		}

		@Override
		public String name() {
			return name;
		}
		@Override
		public String value() {
			return value;
		}
		@Override
		public String domain() {
			return "";
		}
		@Override
		public String path() {
			return "/";
		}
		@Override
		public java.util.Optional<java.time.ZonedDateTime> expiration() {
			return java.util.Optional.empty();
		}
	}

	// ================================================================
	// HttpRequestResponse
	// ================================================================

	static final class TestHttpRequestResponse implements HttpRequestResponse {
		private final HttpRequest request;
		private final HttpResponse response;
		private final Annotations annotations;

		TestHttpRequestResponse(HttpRequest request, HttpResponse response, Annotations annotations) {
			this.request = request;
			this.response = response;
			this.annotations = annotations == null ? new TestAnnotations() : annotations;
		}

		@Override
		public HttpRequest request() {
			return request;
		}
		@Override
		public HttpResponse response() {
			return response;
		}
		@Override
		public HttpService httpService() {
			return request == null ? null : request.httpService();
		}
		@Override
		public Annotations annotations() {
			return annotations;
		}
		@Override
		public java.util.Optional<burp.api.montoya.http.handler.TimingData> timingData() {
			return java.util.Optional.empty();
		}
		@Override
		public String url() {
			return request == null ? null : request.url();
		}
		@Override
		public boolean hasResponse() {
			return response != null;
		}
		@Override
		public ContentType contentType() {
			return request == null ? ContentType.NONE : request.contentType();
		}
		@Override
		public short statusCode() {
			return response == null ? (short) -1 : response.statusCode();
		}
		@Override
		public List<Marker> requestMarkers() {
			return new ArrayList<Marker>();
		}
		@Override
		public List<Marker> responseMarkers() {
			return new ArrayList<Marker>();
		}
		@Override
		public boolean contains(String value, boolean matchCase) {
			return false;
		}
		@Override
		public boolean contains(java.util.regex.Pattern pattern) {
			return false;
		}
		@Override
		public HttpRequestResponse copyToTempFile() {
			return this;
		}
		@Override
		public HttpRequestResponse withAnnotations(Annotations annotationsToSet) {
			return new TestHttpRequestResponse(request, response, annotationsToSet);
		}
		@Override
		public HttpRequestResponse withRequestMarkers(List<Marker> requestMarkersToSet) {
			return this;
		}
		@Override
		public HttpRequestResponse withRequestMarkers(Marker... requestMarkersToSet) {
			return this;
		}
		@Override
		public HttpRequestResponse withResponseMarkers(List<Marker> responseMarkersToSet) {
			return this;
		}
		@Override
		public HttpRequestResponse withResponseMarkers(Marker... responseMarkersToSet) {
			return this;
		}
	}

	// ================================================================
	// Factory methods
	// ================================================================

	@Override
	public HttpRequest httpRequest() {
		return TestHttpRequest.parse(httpService("example.com", 80, false), "GET / HTTP/1.1\r\n\r\n");
	}

	@Override
	public HttpRequest httpRequest(ByteArray byteArray) {
		return TestHttpRequest.parse(httpService("example.com", 80, false),
				byteArray == null ? "" : new String(byteArray.getBytes(), StandardCharsets.UTF_8));
	}

	@Override
	public HttpRequest httpRequest(String rawHttpRequest) {
		return TestHttpRequest.parse(httpService("example.com", 80, false), rawHttpRequest);
	}

	@Override
	public HttpRequest httpRequest(HttpService service, ByteArray byteArray) {
		return TestHttpRequest.parse(service,
				byteArray == null ? "" : new String(byteArray.getBytes(), StandardCharsets.UTF_8));
	}

	@Override
	public HttpRequest httpRequest(HttpService service, String rawHttpRequest) {
		return TestHttpRequest.parse(service, rawHttpRequest);
	}

	@Override
	public HttpRequest httpRequestFromUrl(String url) {
		if (url == null)
			throw new IllegalArgumentException("url must not be null");
		try {
			java.net.URL parsed = new java.net.URL(url);
			String protocol = parsed.getProtocol();
			boolean secure = "https".equalsIgnoreCase(protocol);
			int port = parsed.getPort() != -1 ? parsed.getPort() : (secure ? 443 : 80);
			String host = parsed.getHost();
			String path = parsed.getPath() == null || parsed.getPath().isEmpty() ? "/" : parsed.getPath();
			String query = parsed.getQuery();
			if (query != null && !query.isEmpty())
				path = path + "?" + query;
			HttpService service = httpService(host, port, secure);
			String raw = "GET " + path + " HTTP/1.1\r\n\r\n";
			return TestHttpRequest.parse(service, raw);
		} catch (Exception e) {
			throw new IllegalArgumentException("Cannot parse URL: " + url, e);
		}
	}

	@Override
	public HttpResponse httpResponse() {
		return TestHttpResponse.parse("HTTP/1.1 200 OK\r\n\r\n");
	}

	@Override
	public HttpResponse httpResponse(ByteArray byteArray) {
		return TestHttpResponse
				.parse(byteArray == null ? "" : new String(byteArray.getBytes(), StandardCharsets.UTF_8));
	}

	@Override
	public HttpResponse httpResponse(String rawHttpResponse) {
		return TestHttpResponse.parse(rawHttpResponse);
	}

	@Override
	public HttpRequestResponse httpRequestResponse(HttpRequest request, HttpResponse response) {
		return new TestHttpRequestResponse(request, response, null);
	}

	@Override
	public HttpRequestResponse httpRequestResponse(HttpRequest request, HttpResponse response,
			Annotations annotations) {
		return new TestHttpRequestResponse(request, response, annotations);
	}

	@Override
	public burp.api.montoya.ui.hotkey.HotKey hotkey(String name, String value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.shell.ExecuteOptions executeOptions() {
		throw new UnsupportedOperationException();
	}

	// ================================================================
	// Remaining methods are not exercised by the tested code.
	// ================================================================

	@Override
	public burp.api.montoya.http.message.requests.HttpRequest http2Request(HttpService service,
			List<HttpHeader> headers, ByteArray body) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.message.requests.HttpRequest http2Request(HttpService service,
			List<HttpHeader> headers, String body) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint auditInsertionPoint(String name,
			HttpRequest request, int start, int end) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.audit.issues.AuditIssueDefinition auditIssueDefinition(String name,
			String description, String remediation, burp.api.montoya.scanner.audit.issues.AuditIssueSeverity severity) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.audit.issues.AuditIssue auditIssue(String name, String description,
			String remediation, String issueType, burp.api.montoya.scanner.audit.issues.AuditIssueSeverity severity,
			burp.api.montoya.scanner.audit.issues.AuditIssueConfidence confidence, String riskToBusiness,
			String remediationPriority, burp.api.montoya.scanner.audit.issues.AuditIssueSeverity issueSeverity,
			List<HttpRequestResponse> requestResponses) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.audit.issues.AuditIssue auditIssue(String name, String description,
			String remediation, String issueType, burp.api.montoya.scanner.audit.issues.AuditIssueSeverity severity,
			burp.api.montoya.scanner.audit.issues.AuditIssueConfidence confidence, String riskToBusiness,
			String remediationPriority, burp.api.montoya.scanner.audit.issues.AuditIssueSeverity issueSeverity,
			HttpRequestResponse... requestResponses) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.Selection selection(ByteArray selectedText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.Selection selection(int startIndex, int endIndex) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.Selection selection(ByteArray selectedText, int startIndex, int endIndex) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.collaborator.SecretKey secretKey(String value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction proxyRequestReceivedAction(HttpRequest request,
			Annotations annotations, burp.api.montoya.proxy.MessageReceivedAction messageReceivedAction) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction proxyRequestToBeSentAction(HttpRequest request,
			Annotations annotations, burp.api.montoya.proxy.MessageToBeSentAction messageToBeSentAction) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction proxyResponseToReturnAction(HttpResponse response,
			Annotations annotations, burp.api.montoya.proxy.MessageToBeSentAction messageToBeSentAction) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction proxyResponseReceivedAction(HttpResponse response,
			Annotations annotations, burp.api.montoya.proxy.MessageReceivedAction messageReceivedAction) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.handler.RequestToBeSentAction requestResult(HttpRequest request,
			Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.handler.ResponseReceivedAction responseResult(HttpResponse response,
			Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.HttpRequestTemplate httpRequestTemplate(ByteArray bytes,
			java.util.List<Range> ranges) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.HttpRequestTemplate httpRequestTemplate(HttpRequest request,
			java.util.List<Range> ranges) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.HttpRequestTemplate httpRequestTemplate(ByteArray bytes,
			burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions options) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.HttpRequestTemplate httpRequestTemplate(HttpRequest request,
			burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions options) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.PayloadProcessingResult payloadProcessingResult(ByteArray body,
			burp.api.montoya.intruder.PayloadProcessingAction action) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.collaborator.InteractionFilter interactionIdFilter(String interactionId) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.collaborator.InteractionFilter interactionPayloadFilter(String interactionPayload) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.sitemap.SiteMapFilter prefixFilter(String prefix) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.TextMessageAction continueWithTextMessage(String newText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.TextMessageAction dropTextMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.TextMessageAction textMessageAction(String newText,
			burp.api.montoya.websocket.MessageAction action) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.BinaryMessageAction continueWithBinaryMessage(ByteArray newBody) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.BinaryMessageAction dropBinaryMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.websocket.BinaryMessageAction binaryMessageAction(ByteArray newBody,
			burp.api.montoya.websocket.MessageAction action) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction followUserRulesInitialProxyBinaryMessage(
			ByteArray newBody) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageReceivedAction followUserRulesInitialProxyTextMessage(
			String newText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction interceptInitialProxyBinaryMessage(
			ByteArray newBody) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageReceivedAction interceptInitialProxyTextMessage(String newText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction dropInitialProxyBinaryMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageReceivedAction dropInitialProxyTextMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction doNotInterceptInitialProxyBinaryMessage(
			ByteArray newBody) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageReceivedAction doNotInterceptInitialProxyTextMessage(
			String newText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction continueWithFinalProxyBinaryMessage(
			ByteArray newBody) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageToBeSentAction continueWithFinalProxyTextMessage(
			String newText) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction dropFinalProxyBinaryMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.websocket.TextMessageToBeSentAction dropFinalProxyTextMessage() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedObject persistedObject() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<java.lang.Boolean> persistedBooleanList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<java.lang.Short> persistedShortList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<java.lang.Integer> persistedIntegerList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<java.lang.Long> persistedLongList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<java.lang.String> persistedStringList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<ByteArray> persistedByteArrayList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<HttpRequest> persistedHttpRequestList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<HttpResponse> persistedHttpResponseList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.persistence.PersistedList<HttpRequestResponse> persistedHttpRequestResponseList() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.AuditResult auditResult(
			List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.AuditResult auditResult(
			burp.api.montoya.scanner.audit.issues.AuditIssue... issues) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.AuditConfiguration auditConfiguration(
			burp.api.montoya.scanner.BuiltInAuditConfiguration configuration) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.scanner.CrawlConfiguration crawlConfiguration(String... assets) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.GeneratedPayload payload(String value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.GeneratedPayload payload(ByteArray value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.GeneratedPayload payloadEnd() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.PayloadProcessingResult usePayload(ByteArray payload) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.intruder.PayloadProcessingResult skipPayload() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction requestFinalInterceptResultContinueWith(
			HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction requestFinalInterceptResultContinueWith(
			HttpRequest request, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction requestFinalInterceptResultDrop() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction responseFinalInterceptResultDrop() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction responseFinalInterceptResultContinueWith(
			HttpResponse response, Annotations annotations) {
		throw new UnsupportedOperationException();
	}

	// Intercept results
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultIntercept(
			HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultIntercept(
			HttpRequest request, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultDoNotIntercept(
			HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultDoNotIntercept(
			HttpRequest request, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultFollowUserRules(
			HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultFollowUserRules(
			HttpRequest request, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyRequestReceivedAction requestInitialInterceptResultDrop() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultIntercept(
			HttpResponse response) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultIntercept(
			HttpResponse response, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultDoNotIntercept(
			HttpResponse response) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultDoNotIntercept(
			HttpResponse response, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultFollowUserRules(
			HttpResponse response) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultFollowUserRules(
			HttpResponse response, Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseReceivedAction responseInitialInterceptResultDrop() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction responseFinalInterceptResultContinueWith(
			HttpResponse response) {
		throw new UnsupportedOperationException();
	}

	// Result / action factories
	@Override
	public burp.api.montoya.http.handler.RequestToBeSentAction requestResult(HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.handler.RequestToBeSentAction requestResult(
			burp.api.montoya.http.handler.RequestAction requestAction, HttpRequest request, HttpResponse response,
			Annotations annotations) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.handler.ResponseReceivedAction responseResult(HttpResponse response) {
		throw new UnsupportedOperationException();
	}
	@Override
	public HighlightColor highlightColor(String hexColor) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.sessions.ActionResult actionResult(HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.sessions.ActionResult actionResult(HttpRequest request, Annotations annotations) {
		throw new UnsupportedOperationException();
	}

	// UI / options / JSON / settings
	@Override
	public burp.api.montoya.ui.menu.Menu menu(String label) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.menu.BasicMenuItem basicMenuItem(String label) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.RequestOptions requestOptions() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.RequestEngineOptions requestEngineOptions() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.ResourcePool resourcePool() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.ResourcePool defaultResourcePool() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.ResourcePool existingResourcePool(String name) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.SourcedRequest sourcedRequest(HttpRequest request) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.http.execution.SourcedRequest sourcedRequest(HttpRequest request, String label) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonNode jsonNode(String json) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonArrayNode jsonArrayNode() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonArrayNode jsonArrayNode(
			List<? extends burp.api.montoya.utilities.json.JsonNode> nodes) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonArrayNode jsonArrayNode(
			burp.api.montoya.utilities.json.JsonNode... nodes) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonBooleanNode jsonBooleanNode(boolean value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonNullNode jsonNullNode() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonNumberNode jsonNumberNode(long value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonNumberNode jsonNumberNode(double value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonNumberNode jsonNumberNode(Number value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonObjectNode jsonObjectNode() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonObjectNode jsonObjectNode(
			Map<String, ? extends burp.api.montoya.utilities.json.JsonNode> entries) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.utilities.json.JsonStringNode jsonStringNode(String value) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ai.chat.PromptOptions promptOptions() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ai.chat.Message systemMessage(String text) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ai.chat.Message userMessage(String text) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ai.chat.Message assistantMessage(String text) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelBuilder settingsPanel() {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting integerSetting(String name) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting integerSetting(String name, int defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting integerSetting(String name, String description) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting integerSetting(String name, String description,
			int defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting booleanSetting(String name) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting booleanSetting(String name, boolean defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting booleanSetting(String name, String description) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting booleanSetting(String name, String description,
			boolean defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting stringSetting(String name) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting stringSetting(String name, String defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting stringSetting(String name, String description,
			String defaultValue) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting listSetting(String name, String... defaultValues) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting listSetting(String name, List<String> defaultValues,
			String description) {
		throw new UnsupportedOperationException();
	}
	@Override
	public burp.api.montoya.ui.settings.SettingsPanelSetting listSetting(String name, String description,
			List<String> defaultValues, String choice) {
		throw new UnsupportedOperationException();
	}
}
