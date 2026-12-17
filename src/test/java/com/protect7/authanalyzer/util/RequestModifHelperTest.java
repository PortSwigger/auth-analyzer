package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertEquals;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.entities.TokenPriority;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.AbstractTest;

public class RequestModifHelperTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	private static HttpRequest makeRequest(String raw) {
		HttpService service = HttpService.httpService("example.com", 80, false);
		return HttpRequest.httpRequest(service, ByteArray.byteArray(raw.getBytes()));
	}

	private static Session makeSession(String name, ArrayList<Token> tokens, ArrayList<MatchAndReplace> macros) {
		return new Session(name, "", false, "", false, false, null, false, tokens, macros, null);
	}

	private static Token token(String name, String value, EnumSet<TokenLocation> locations) {
		return new TokenBuilder().setName(name).setValue(value).setTokenLocationSet(locations).setIsUrlEncoded(false)
				.build();
	}

	@Test
	public void getModifiedHeadersReplacesInsertedHeader() {
		Session session = makeSession("s", new ArrayList<Token>(), new ArrayList<MatchAndReplace>());
		String headersToReplace = "X-Test: $$mytoken$$";
		session.setHeadersToReplace(headersToReplace);

		Token token = token("mytoken", "abc", EnumSet.of(TokenLocation.BODY));
		// need the header to contain the insertion point for the token name
		// (the header "X-Test: $$mytoken$$" embeds "$$mytoken$$" -> replace with "abc")
		List<String> lines = new ArrayList<String>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: $$mytoken$$");

		// simulate: headerToReplace list comes from session; token must be visible to
		// getModifiedHeaders
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token);
		Session sessionWithToken = new Session("s", "", false, "", false, false, null, false, tokens,
				new ArrayList<MatchAndReplace>(), null);
		sessionWithToken.setHeadersToReplace("X-Test: $$mytoken$$");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, sessionWithToken);
		assertNotNull(modified);
		assertEquals("X-Test: abc", modified.get(1));
	}

	@Test
	public void getModifiedHeadersRemovesConfiguredHeadersByKey() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Session session = new Session("s", "", true, "X-Remove: x\r\nX-Other: y", false, false, null, false, tokens,
				new ArrayList<MatchAndReplace>(), null);
		session.setRemoveHeaders(true);

		List<String> lines = new ArrayList<String>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Remove: 1");
		lines.add("X-Other: 2");
		lines.add("X-Keep: 3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("X-Keep: 3", modified.get(1));
	}

	@Test
	public void getModifiedHeadersSwitchesMethodToOptionsWhenCorsTested() {
		Session session = makeSession("s", new ArrayList<Token>(), new ArrayList<MatchAndReplace>());
		session.setTestCors(true);

		List<String> lines = new ArrayList<String>();
		lines.add("GET /path HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("OPTIONS /path HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersReplacesTokenInPath() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		List<String> lines = new ArrayList<String>();
		lines.add("GET /mytoken/abc/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET /mytoken/abc123/xyz HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedRequestReplacesUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /path?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.parameters().stream()
				.anyMatch(p -> p.name().equals("token") && p.value().equals("new-value")));
		assertTrue(modified.toString().contains("new-value"));
	}

	@Test
	public void getModifiedRequestReplacesBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.BODY)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\ntoken=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=new-value"));
		assertFalse(modified.bodyToString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestReplacesAliasNamedParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = token("secret", "new-value", EnumSet.of(TokenLocation.BODY));
		token = new TokenBuilder().setName("secret").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setAliases("real-name")
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 24\r\n\r\nreal-name=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("real-name=new-value"));
	}

	@Test
	public void getModifiedRequestWildcardReplacesAllParameters() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token wildcard = new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(true)
				.build();
		tokens.add(wildcard);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /?token=old&other=other HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String query = modified.toString();
		assertTrue(query.contains("token=replaced"));
		assertTrue(query.contains("other=replaced"));
	}

	@Test
	public void getModifiedRequestRemovesParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = new TokenBuilder().setName("token").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).setIsRemove(true).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /path?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.toString().contains("token=old"));
		assertTrue(modified.toString().contains("other=1"));
	}

	@Test
	public void getModifiedRequestAddsMissingUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /path?other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=new-value"));
		assertTrue(modified.toString().contains("other=1"));
	}

	@Test
	public void getModifiedRequestReplacesJsonBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"csrf\":\"old\",\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
		assertTrue(modified.bodyToString().contains("\"other\":"));
	}

	@Test
	public void getModifiedRequestRemovesJsonBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = new TokenBuilder().setName("csrf").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsRemove(true).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"csrf\":\"old\",\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.bodyToString().contains("\"csrf\""));
		assertTrue(modified.bodyToString().contains("\"other\""));
	}

	@Test
	public void getModifiedRequestAddsMissingJsonParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Token token = new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("\"csrf\":\"secret\""));
	}

	@Test
	public void getModifiedRequestAppliesMatchAndReplace() {
		ArrayList<MatchAndReplace> macros = new ArrayList<MatchAndReplace>();
		macros.add(new MatchAndReplace("old", "new"));
		Session session = makeSession("s", new ArrayList<Token>(), macros);

		HttpRequest request = makeRequest("GET /oldpath?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("newpath"));
		assertTrue(modified.toString().contains("token=new"));
	}

	@Test
	public void getModifiedRequestDoesNotMatchJsonWhenBodyIsNotJson() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("token", "new", EnumSet.of(TokenLocation.JSON)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\nnot a json body");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified); // unparseable JSON is logged and request is returned unchanged
		assertTrue(modified.toString().contains("not a json body"));
	}

	@Test
	public void getModifiedJsonRequestNumbersAndBooleansAndNull() {
		// int value
		Token intToken = new TokenBuilder().setName("num").setValue("42")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"num\":0}");
		List<String> tokens = new ArrayList<String>(); // unused
		ArrayList<Token> tokenList = new ArrayList<Token>();
		tokenList.add(intToken);
		Session session = makeSession("s", tokenList, new ArrayList<MatchAndReplace>());
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("42"));

		// boolean value
		Token boolToken = new TokenBuilder().setName("flag").setValue("true")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokenList = new ArrayList<Token>();
		tokenList.add(boolToken);
		session = makeSession("s", tokenList, new ArrayList<MatchAndReplace>());
		request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"flag\":false}");
		modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("true"));

		// null value
		Token nullToken = new TokenBuilder().setName("nullish").setValue("null")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokenList = new ArrayList<Token>();
		tokenList.add(nullToken);
		session = makeSession("s", tokenList, new ArrayList<MatchAndReplace>());
		request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"nullish\":\"x\"}");
		modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("null"));
	}

	@Test
	public void tokenPriorityIncrementsOnReplace() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		TokenPriority priority = new TokenPriority();
		HttpRequest request = makeRequest("GET /path?token=old HTTP/1.1\r\n\r\n");
		RequestModifHelper.getModifiedRequest(request, session, priority);
		assertEquals(1, priority.getPriority());
	}

	@Test
	public void getModifiedHeadersKeepsAppendixWhenPathContainsQuery() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		List<String> lines = new ArrayList<String>();
		lines.add("GET /mytoken/abc/xyz?a=b HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/abc123/xyz?a=b HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersReplacesCaseSensitiveTokenInPath() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("MyToken").setValue("abc123")
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(true).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		List<String> lines = new ArrayList<String>();
		lines.add("GET /MyToken/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /MyToken/abc123 HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersReplacesSemicolonSyntaxPathParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token("mytoken", "abc", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		List<String> lines = new ArrayList<String>();
		lines.add("GET /path;mytoken=old;next HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /path;mytoken=abc;next HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersDoesNotReplacePathTokenWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		List<String> lines = new ArrayList<String>();
		lines.add("GET /mytoken/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/xyz HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersKeepsOriginalHeaderForInsertionPointWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());
		session.setHeadersToReplace("X-Test: $$mytoken$$");

		List<String> lines = new ArrayList<String>();
		lines.add("GET / HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("X-Test: $$mytoken$$", modified.get(1));
	}

	@Test
	public void getModifiedHeadersReplacesDuplicateKeyHeadersByFirstOccurrence() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());
		session.setHeadersToReplace("X-Test: a\r\nX-Test: b");

		List<String> lines = new ArrayList<String>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("X-Test: b", modified.get(1));
	}

	@Test
	public void getModifiedRequestReplacesCaseInsensitiveUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /?TOKEN=old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("new-value"));
	}

	@Test
	public void getModifiedRequestDoesNotWildcardReplaceWhenNotStatic() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(false)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest("GET /?token=old&other=other HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=old"));
		assertTrue(modified.toString().contains("other=other"));
	}

	@Test
	public void getModifiedRequestAddsMissingBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nother=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=new-value"));
	}

	@Test
	public void getModifiedRequestAddsMissingMultipartBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=----boundary\r\nContent-Length: 20\r\n\r\n--boundary\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token") || modified.toString().contains("token"));
	}

	@Test
	public void getModifiedRequestRemovesBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("token").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsRemove(true).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\ntoken=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.bodyToString().contains("token=old"));
		assertTrue(modified.bodyToString().contains("other=1"));
	}

	@Test
	public void getModifiedJsonRequestLeavesRequestUnchangedWhenValueNullAndNotRemove() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("csrf").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
				.setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"csrf\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("csrf"));
	}

	@Test
	public void getModifiedJsonRequestRecursesIntoNestedObjects() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"wrapper\":{\"csrf\":\"old\"}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
		assertFalse(modified.bodyToString().contains("old"));
	}

	@Test
	public void getModifiedJsonRequestRecursesIntoArrayElements() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n[{\"csrf\":\"old\"}]");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
	}

	@Test
	public void getModifiedJsonRequestMatchesCaseInsensitiveKey() {
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<MatchAndReplace>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"CSRF\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
	}
}
