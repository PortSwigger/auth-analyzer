package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.EnumSet;

import org.junit.Test;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;

public class TokenTest extends AbstractTest {

	@Test
	public void builderCreatesTokenWithAllAttributes() {
		EnumSet<TokenLocation> tokenLocations = EnumSet.of(TokenLocation.URL, TokenLocation.BODY);
		EnumSet<AutoExtractLocation> autoExtractLocations = EnumSet.of(AutoExtractLocation.COOKIE,
				AutoExtractLocation.HTML);
		EnumSet<FromToExtractLocation> fromToLocations = EnumSet.of(FromToExtractLocation.HTML,
				FromToExtractLocation.BODY);

		Token token = new TokenBuilder().setName("token").setValue("secret").setExtractName("csrf")
				.setGrepFromString("from").setGrepToString("to").setIsRemove(true).setIsAutoExtract(true)
				.setIsStaticValue(false).setIsFromToString(true).setIsPromptForInput(true)
				.setTokenLocationSet(tokenLocations).setAutoExtractLocationSet(autoExtractLocations)
				.setFromToExtractLocationSet(fromToLocations).setIsCaseSensitiveTokenName(false)
				.setIsAddIfNotExists(true).setIsUrlEncoded(false).setIsUrlDecoded(true).setAliases("a1, a2").build();

		assertEquals("token", token.getName());
		assertEquals("secret", token.getValue());
		assertEquals("csrf", token.getExtractName());
		assertEquals("from", token.getGrepFromString());
		assertEquals("to", token.getGrepToString());
		assertTrue(token.isRemove());
		assertTrue(token.isAutoExtract());
		assertFalse(token.isStaticValue());
		assertTrue(token.isFromToString());
		assertTrue(token.isPromptForInput());
		assertEquals(tokenLocations, token.getTokenLocationSet());
		assertEquals(autoExtractLocations, token.getAutoExtractLocationSet());
		assertEquals(fromToLocations, token.getFromToExtractLocationSet());
		assertFalse(token.isCaseSensitiveTokenName());
		assertTrue(token.isAddIfNotExists());
		assertEquals("a1, a2", token.getAliases());
	}

	@Test
	public void builderDefaultsToExpectedValues() {
		Token token = new TokenBuilder().build();
		assertEquals("", token.getAliases());
		assertFalse(token.isRemove());
		assertFalse(token.isAutoExtract());
		assertFalse(token.isStaticValue());
		assertFalse(token.isFromToString());
		assertFalse(token.isPromptForInput());
		assertTrue(token.isCaseSensitiveTokenName());
		assertFalse(token.isAddIfNotExists());
		assertEquals("", token.getAliases());
	}

	@Test
	public void builderDefaultsToUrlEncodedName() {
		TokenBuilder builder = new TokenBuilder();
		assertTrue(builder.isUrlEncoded());
		assertFalse(builder.isUrlDecoded());
	}

	@Test
	public void urlEncodedValueIsEncoded() {
		Token token = new TokenBuilder().setName("token").setValue("a b&c").setIsUrlEncoded(true).build();
		assertEquals("a+b%26c", token.getValue());
	}

	@Test
	public void urlDecodedValueIsDecoded() {
		Token token = new TokenBuilder().setName("token").setValue("a+b%26c").setIsUrlEncoded(false)
				.setIsUrlDecoded(true).build();
		assertEquals("a b&c", token.getValue());
	}

	@Test
	public void plainValueIsReturnedUnchanged() {
		Token token = new TokenBuilder().setName("token").setValue("plain").setIsUrlEncoded(false).build();
		assertEquals("plain", token.getValue());
	}

	@Test
	public void urlEncodedNameIsEncoded() {
		Token token = new TokenBuilder().setName("user name").build();
		assertEquals("user+name", token.getUrlEncodedName());
	}

	@Test
	public void getHeaderInsertionPointNameUsesInsertionPointIdentifier() {
		Token token = new TokenBuilder().setName("csrf").build();
		assertEquals("$$csrf$$", token.getHeaderInsertionPointName());
	}

	@Test
	public void doLocationChecksReflectEnumSets() {
		Token token = new TokenBuilder().setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE, TokenLocation.JSON))
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML))
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.BODY)).build();
		assertTrue(token.doReplaceAtLocation(TokenLocation.COOKIE));
		assertTrue(token.doReplaceAtLocation(TokenLocation.JSON));
		assertFalse(token.doReplaceAtLocation(TokenLocation.URL));
		assertTrue(token.doAutoExtractAtLocation(AutoExtractLocation.HTML));
		assertFalse(token.doAutoExtractAtLocation(AutoExtractLocation.JSON));
		assertTrue(token.doFromToExtractAtLocation(FromToExtractLocation.BODY));
		assertFalse(token.doFromToExtractAtLocation(FromToExtractLocation.ALL));
	}

	@Test
	public void priorityAndRequestResponseRoundTrip() {
		Token token = new TokenBuilder().setName("token").build();
		assertEquals(0, token.getPriority());
		token.setPriority(3);
		assertEquals(3, token.getPriority());

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpRequestResponse response = HttpRequestResponse.httpRequestResponse(request, null);
		assertEquals(null, token.getRequestResponse());
		token.setRequestResponse(response);
		assertEquals(response, token.getRequestResponse());
	}

	@Test
	public void sortStringContainsKeyAttributes() {
		Token token = new TokenBuilder().setName("abc").setIsAutoExtract(true).setIsStaticValue(false).build();
		assertTrue(token.sortString().contains("abc"));
		assertTrue(token.sortString().startsWith("true"));
	}

	@Test
	public void legacyConstructorCreatesToken() {
		Token token = new Token("legacy", EnumSet.of(TokenLocation.URL), EnumSet.of(AutoExtractLocation.COOKIE),
				EnumSet.of(FromToExtractLocation.HEADER), "value", "extract", "from", "to", true, false, false, false,
				false, true, true, true, "ignored");
		assertEquals("legacy", token.getName());
		assertEquals("value", token.getValue());
		assertEquals("extract", token.getExtractName());
		assertTrue(token.isRemove());
		assertTrue(token.isCaseSensitiveTokenName());
		assertTrue(token.isAddIfNotExists());
	}

	@Test
	public void getValueWithNullValueReturnsNullRegardlessOfEncodingFlags() {
		Token encoded = new TokenBuilder().setName("token").setValue(null).setIsUrlEncoded(true).build();
		assertNull(encoded.getValue());

		Token decoded = new TokenBuilder().setName("token").setValue(null).setIsUrlDecoded(true).build();
		assertNull(decoded.getValue());

		Token both = new TokenBuilder().setName("token").setValue(null).setIsUrlEncoded(true).setIsUrlDecoded(true)
				.build();
		assertNull(both.getValue());
	}

	@Test
	public void getValueEncodesAndDecodesTogether() {
		Token token = new TokenBuilder().setName("token").setValue("a b").setIsUrlEncoded(true).setIsUrlDecoded(false)
				.build();
		assertEquals("a+b", token.getValue());
	}
}
