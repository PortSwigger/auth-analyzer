package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.EnumSet;
import org.junit.Test;

import com.protect7.authanalyzer.util.BypassConstants;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;

public class SimpleEntitiesTest extends AbstractTest {

	@Test
	public void rangeStoresBounds() {
		Range range = new Range(1, 50);
		assertEquals(1, range.getMinimum());
		assertEquals(50, range.getMaximum());
	}

	@Test
	public void matchAndReplaceStoresBothParts() {
		MatchAndReplace mr = new MatchAndReplace("a", "b");
		assertEquals("a", mr.getMatch());
		assertEquals("b", mr.getReplace());
	}

	@Test
	public void tokenPriorityRoundTrips() {
		TokenPriority priority = new TokenPriority();
		assertEquals(0, priority.getPriority());
		priority.setPriority(10);
		assertEquals(10, priority.getPriority());
	}

	@Test
	public void enumsExposeNames() {
		assertEquals("Cookie", TokenLocation.COOKIE.getName());
		assertEquals("JSON Object", AutoExtractLocation.JSON.getName());
		assertEquals("Plain Text", FromToExtractLocation.TEXT.getName());
		assertEquals("N/A", BypassConstants.NA.getName());
		assertEquals("SIMILAR", BypassConstants.SIMILAR.toString());
	}

	@Test
	public void enumDefaultSetsAreValid() {
		assertEquals(EnumSet.of(AutoExtractLocation.COOKIE, AutoExtractLocation.HTML, AutoExtractLocation.JSON),
				AutoExtractLocation.getDefaultSet());
		assertEquals(
				EnumSet.of(FromToExtractLocation.HEADER, FromToExtractLocation.BODY, FromToExtractLocation.HTML,
						FromToExtractLocation.JSON, FromToExtractLocation.XML, FromToExtractLocation.TEXT),
				FromToExtractLocation.getDefaultSet());
	}

	@Test
	public void originalRequestResponseComparesByIdAndExposesEndpoint() {
		OriginalRequestResponse first = makeOriginalRequestResponse(1, "example.com", "/path?q=1");
		OriginalRequestResponse second = makeOriginalRequestResponse(2, "example.com", "/path?q=2");
		assertTrue(first.compareTo(second) < 0);
		assertTrue(first.getEndpoint().contains("example.com"));
		assertEquals("GET", first.getMethod());
		assertEquals("example.com", first.getHost());
		assertEquals("/path?q=1", first.getUrl());
		assertEquals("info", first.getInfoText());
		assertEquals(200, first.getStatusCode());
		assertEquals(42, first.getResponseContentLength());
		assertEquals("", first.getComment());
		assertEquals(false, first.isMarked());
		first.setMarked(true);
		assertEquals(true, first.isMarked());
		first.setComment("note");
		assertEquals("note", first.getComment());
	}

	private OriginalRequestResponse makeOriginalRequestResponse(int id, String host, String url) {
		HttpService service = HttpService.httpService(host, 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray(("GET " + url + " HTTP/1.1\r\n\r\n").getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n");
		HttpRequestResponse requestResponse = HttpRequestResponse.httpRequestResponse(request, response);
		return new OriginalRequestResponse(id, requestResponse, "GET", url, "info", 200, 42);
	}

	@Test
	public void analyzerRequestResponseExposesValues() {
		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n");
		HttpRequestResponse requestResponse = HttpRequestResponse.httpRequestResponse(request, response);
		AnalyzerRequestResponse analyzer = new AnalyzerRequestResponse(requestResponse, BypassConstants.SAME, "info",
				200, 42);

		assertEquals(BypassConstants.SAME, analyzer.getStatus());
		assertEquals("info", analyzer.getInfoText());
		assertEquals(200, analyzer.getStatusCode());
		assertEquals(42, analyzer.getResponseContentLength());
		assertEquals(requestResponse, analyzer.getRequestResponse());
	}
}
