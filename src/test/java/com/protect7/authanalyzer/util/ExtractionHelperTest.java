package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.EnumSet;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.entities.AutoExtractLocation;
import com.protect7.authanalyzer.entities.FromToExtractLocation;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class ExtractionHelperTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	private static HttpResponse responseFromRaw(String raw) {
		return HttpResponse.httpResponse(raw);
	}

	private static HttpRequest requestFromRaw(String raw) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 80, false),
				ByteArray.byteArray(raw.getBytes()));
	}

	@Test
	public void extractCurrentTokenValueReadsCookieToken() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=abc123; Path=/\r\n\r\nbody");

		Token token = new TokenBuilder().setName("session").setExtractName("session")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("abc123", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueReadsHtmlInputField() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><form><input type=\"text\" name=\"csrf\" value=\"tok123\"/></form></html>");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("tok123", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueReadsHtmlMetaTagViaContentAttribute() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><meta name=\"csrf\" content=\"meta-value\"/></head></html>");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("meta-value", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueFailsForHtmlWithoutMatchingField() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><p>No fields here</p></body></html>");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML)).setIsAutoExtract(true).build();

		assertFalse(ExtractionHelper.extractCurrentTokenValue(response, token));
	}

	@Test
	public void extractCurrentTokenValueReadsJsonLeaf() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrf\":\"tok456\",\"nested\":{\"other\":\"x\"}}");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("tok456", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueReadsJsonLeafRecursively() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"nested\":{\"deep\":{\"target\":\"deep-value\"}}}");

		Token token = new TokenBuilder().setName("target").setExtractName("target")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("deep-value", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueFailsWhenJsonIsUnparseable() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\nnot-json-at-all!!!");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON)).setIsAutoExtract(true).build();

		assertFalse(ExtractionHelper.extractCurrentTokenValue(response, token));
	}

	@Test
	public void extractCurrentTokenValueFailsForUnmatchedCookie() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: other=abc\r\n\r\nbody");

		Token token = new TokenBuilder().setName("session").setExtractName("session")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE)).setIsAutoExtract(true).build();

		assertFalse(ExtractionHelper.extractCurrentTokenValue(response, token));
	}

	@Test
	public void getTokenValueFromInputFieldReturnsValueFromValueAttr() {
		String html = "<html><input type=\"text\" name=\"x\" value=\"hello\"/></html>";
		assertEquals("hello", ExtractionHelper.getTokenValueFromInputField(html, "x"));
	}

	@Test
	public void getTokenValueFromInputFieldReturnsContentAttrForMetaTag() {
		String html = "<html><head><meta name=\"x\" content=\"meta-value\"/></head></html>";
		assertEquals("meta-value", ExtractionHelper.getTokenValueFromInputField(html, "x"));
	}

	@Test
	public void getTokenValueFromInputFieldReturnsNullWhenMissing() {
		String html = "<html><body>nothing</body></html>";
		assertNull(ExtractionHelper.getTokenValueFromInputField(html, "x"));
	}

	@Test
	public void getTokenValueFromInputFieldSkipsEmptyValueAndFallsBackToContent() {
		String html = "<html><head><meta name=\"x\" value=\"\" content=\"meta-fallback\"/></head></html>";
		assertEquals("meta-fallback", ExtractionHelper.getTokenValueFromInputField(html, "x"));
	}

	@Test
	public void extractTokenWithFromToStringExtractsBodyValueWithGrepTo() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsomeprefix=ABCdef second\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("someprefix=").setGrepToString(" ").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("ABCdef", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringExtractsUntilLineEndWithoutGrepTo() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsomeprefix=ABCdef\notherline\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("someprefix=").setGrepToString("").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("ABCdef", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringExtractsHeaderRegion() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nX-Custom: myprefix=headertok\r\nContent-Type: text/plain\r\n\r\nbody\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.HEADER))
				.setIsFromToString(true).setGrepFromString("myprefix=").setGrepToString("\r").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("headertok", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringHandlesHeaderAndBody() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nX-Custom: marker=headerval\r\nContent-Type: text/plain\r\n\r\nbody=bodyval\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.HEADER,
						FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("marker=").setGrepToString("\r").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("headerval", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringExtractsFromHtmlDocumentLocation() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>prefix=value content</body></html>");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.HTML, FromToExtractLocation.HEADER,
						FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("prefix=").setGrepToString(" ").build();

		boolean result = ExtractionHelper.extractTokenWithFromToString(response, token);
		assertTrue(result);
		assertEquals("value", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringReturnsFalseWhenGrepFromMissing() {
		HttpResponse response = responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\notherline\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("absent-marker").setGrepToString("").build();

		assertFalse(ExtractionHelper.extractTokenWithFromToString(response, token));
	}

	@Test
	public void extractTokenWithFromToStringReturnsFalseWhenGrepToNotFound() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsomeprefix=ABCdef without delimiter\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("someprefix=").setGrepToString("ENDMARKER").build();

		assertFalse(ExtractionHelper.extractTokenWithFromToString(response, token));
	}

	@Test
	public void extractTokenWithFromToStringUsesAllLocation() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsomeprefix=ABCdef\n");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(
						EnumSet.of(FromToExtractLocation.ALL, FromToExtractLocation.HEADER, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("someprefix=").setGrepToString("").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("ABCdef", token.getValue());
	}

	@Test
	public void extractTokensFromMessagesCreatesStaticUrlAndCookieTokens() {
		HttpRequest request = requestFromRaw("GET /?csrf=tokenvalue HTTP/1.1\r\nCookie: session=abc\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=responsecookie\r\n\r\nbody"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean csrfToken = false;
		boolean sessionToken = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName())) {
				csrfToken = true;
				assertEquals("tokenvalue", token.getValue());
			}
			if ("session".equals(token.getName())) {
				sessionToken = true;
				assertTrue(token.isAutoExtract());
			}
		}
		assertTrue("expected a csrf token", csrfToken);
		assertTrue("expected a session cookie token", sessionToken);
	}

	@Test
	public void extractTokensFromMessagesCreatesDynamicTokenFromDynamicPattern() {
		HttpRequest request = requestFromRaw("GET /?viewstate=VIEWSTATE_VALUE HTTP/1.1\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean viewstateFound = false;
		for (Token token : tokens) {
			if ("viewstate".equals(token.getName())) {
				viewstateFound = true;
				assertTrue(token.isAutoExtract());
				assertEquals("VIEWSTATE_VALUE", token.getValue());
			}
		}
		assertTrue("expected a viewstate token", viewstateFound);
	}

	@Test
	public void extractTokensFromMessagesCreatesJsonToken() {
		HttpRequest request = requestFromRaw(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"csrf\":\"jsonvalue\"}");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrf\":\"jsontoken\"}"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean csrfToken = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName())) {
				csrfToken = true;
				assertTrue(token.getTokenLocationSet().contains(TokenLocation.JSON));
			}
		}
		assertTrue("expected a csrf token", csrfToken);
	}

	@Test
	public void extractTokensFromMessagesSkipsRequestWithNoRequestAndNoTokens() {
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(null, null);
		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});
		assertNotNull(tokens);
		assertTrue(tokens.isEmpty());
	}

	@Test
	public void extractTokensFromMessagesSortsByPriority() {
		// Sessions of tokens must be sorted by sortString order; a failure here is a
		// regression signal
		HttpRequest request = requestFromRaw("GET /?csrf=a&viewstate=b HTTP/1.1\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});
		assertNotNull(tokens);
		for (int i = 1; i < tokens.size(); i++) {
			assertTrue(tokens.get(i - 1).sortString().compareTo(tokens.get(i).sortString()) <= 0);
		}
	}

	@Test
	public void extractTokenWithFromToStringHandlesXmlLocation() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<root>prefix=xmlvalue</root>");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.XML, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("prefix=").setGrepToString("<").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("xmlvalue", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringHandlesScriptLocation() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nprefix=jsvalue; other()");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.SCRIPT, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("prefix=").setGrepToString(";").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("jsvalue", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringHandlesCssLocation() {
		HttpResponse response = responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nprefix=cssvalue; }");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.CSS, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("prefix=").setGrepToString(";").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("cssvalue", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringExtractsWhenMimeTypeIsNone() {
		HttpResponse response = responseFromRaw("HTTP/1.1 200 OK\r\n\r\nsomeprefix=ABCdef");

		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.BODY)).setIsFromToString(true)
				.setGrepFromString("someprefix=").setGrepToString("").build();

		assertTrue(ExtractionHelper.extractTokenWithFromToString(response, token));
		assertEquals("ABCdef", token.getValue());
	}

	@Test
	public void extractTokenWithFromToStringReturnsFalseForNullResponse() {
		Token token = new TokenBuilder().setName("tok").setExtractName("tok")
				.setFromToExtractLocationSet(
						EnumSet.of(FromToExtractLocation.ALL, FromToExtractLocation.HEADER, FromToExtractLocation.BODY))
				.setIsFromToString(true).setGrepFromString("x").setGrepToString("").build();

		assertFalse(ExtractionHelper.extractTokenWithFromToString(null, token));
	}

	@Test
	public void getTokenValueFromInputFieldReturnsNullWhenFieldHasNoContent() {
		String html = "<html><head><meta name=\"x\" content=\"\"/></head></html>";
		assertNull(ExtractionHelper.getTokenValueFromInputField(html, "x"));
	}

	@Test
	public void extractCurrentTokenValueReadsJsonLeafInsideNestedArray() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"csrf\":\"nested-value\"}]");

		Token token = new TokenBuilder().setName("csrf").setExtractName("csrf")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON)).setIsAutoExtract(true).build();

		assertTrue(ExtractionHelper.extractCurrentTokenValue(response, token));
		assertEquals("nested-value", token.getValue());
	}

	@Test
	public void extractCurrentTokenValueFailsWhenJsonLeafIsMissing() {
		HttpResponse response = responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"other\":\"x\"}");

		Token token = new TokenBuilder().setName("target").setExtractName("target")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON)).setIsAutoExtract(true).build();

		assertFalse(ExtractionHelper.extractCurrentTokenValue(response, token));
	}

	@Test
	public void extractTokensFromMessagesCreatesBodyTokenFromFormParam() {
		HttpRequest request = requestFromRaw(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 16\r\n\r\ncsrf=bodytoken");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean found = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName())) {
				found = true;
				assertTrue(token.getTokenLocationSet().contains(TokenLocation.BODY));
				assertEquals("bodytoken", token.getValue());
			}
		}
		assertTrue("expected a csrf body token", found);
	}

	@Test
	public void extractTokensFromMessagesCreatesCookieTokenFromCookieParam() {
		HttpRequest request = requestFromRaw("GET / HTTP/1.1\r\nCookie: csrf=cookievalue\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean found = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName())) {
				found = true;
				assertTrue(token.getTokenLocationSet().contains(TokenLocation.COOKIE));
				assertTrue(token.isAutoExtract());
			}
		}
		assertTrue("expected a csrf cookie token", found);
	}

	@Test
	public void extractTokensFromMessagesReusesAutoExtractFlagAcrossMessages() {
		HttpRequest request = requestFromRaw("GET /?viewstate=v1 HTTP/1.1\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody"));

		ArrayList<Token> tokens1 = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});
		ArrayList<Token> tokens2 = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});
		// must not throw; both runs should yield a viewstate token
		boolean found1 = false, found2 = false;
		for (Token token : tokens1) {
			if ("viewstate".equals(token.getName()))
				found1 = true;
		}
		for (Token token : tokens2) {
			if ("viewstate".equals(token.getName()))
				found2 = true;
		}
		assertTrue(found1 && found2);
	}

	@Test
	public void extractTokensFromMessagesCreatesJsonTokenFromJsonResponse() {
		HttpRequest request = requestFromRaw("GET / HTTP/1.1\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, responseFromRaw(
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrf\":\"token\",\"wrapper\":{\"other\":\"x\"}}"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean csrfToken = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName())) {
				csrfToken = true;
				assertTrue(token.isAutoExtract());
				assertTrue(token.getTokenLocationSet().contains(TokenLocation.JSON));
			}
		}
		assertTrue("expected a csrf token from JSON response", csrfToken);
	}

	@Test
	public void extractTokensFromMessagesCreatesJsonTokenFromArrayResponse() {
		HttpRequest request = requestFromRaw("GET / HTTP/1.1\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				responseFromRaw("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"csrf\":\"arr-token\"}]"));

		ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(new HttpRequestResponse[]{message});

		boolean csrfToken = false;
		for (Token token : tokens) {
			if ("csrf".equals(token.getName()))
				csrfToken = true;
		}
		assertTrue("expected a csrf token from JSON array response", csrfToken);
	}
}
