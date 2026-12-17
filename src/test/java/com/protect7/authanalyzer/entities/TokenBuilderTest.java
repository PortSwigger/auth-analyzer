package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.EnumSet;
import org.junit.Test;
import com.protect7.authanalyzer.support.AbstractTest;

public class TokenBuilderTest extends AbstractTest {

	@Test
	public void defaults() {
		TokenBuilder builder = new TokenBuilder();
		assertEquals(null, builder.getName());
		assertEquals(null, builder.getValue());
		assertEquals(null, builder.getExtractName());
		assertEquals(null, builder.getGrepFromString());
		assertEquals(null, builder.getGrepToString());
		assertFalse(builder.isRemove());
		assertFalse(builder.isAutoExtract());
		assertFalse(builder.isStaticValue());
		assertFalse(builder.isFromToString());
		assertFalse(builder.isPromptForInput());
		assertEquals(EnumSet.allOf(TokenLocation.class), builder.getTokenLocationSet());
		assertEquals(AutoExtractLocation.getDefaultSet(), builder.getAutoExtractLocationSet());
		assertEquals(FromToExtractLocation.getDefaultSet(), builder.getFromToExtractLocationSet());
		assertTrue(builder.isCaseSensitiveTokenName());
		assertFalse(builder.isAddIfNotExists());
		assertTrue(builder.isUrlEncoded());
		assertFalse(builder.isUrlDecoded());
		assertEquals("", builder.getAliases());
	}

	@Test
	public void settersAreChainableAndPersistent() {
		TokenBuilder builder = new TokenBuilder();
		builder.setName("name").setValue("value").setExtractName("extract").setGrepFromString("from")
				.setGrepToString("to").setIsRemove(true).setIsAutoExtract(true).setIsStaticValue(true)
				.setIsFromToString(true).setIsPromptForInput(true).setTokenLocationSet(EnumSet.of(TokenLocation.URL))
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON))
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.TEXT)).setIsCaseSensitiveTokenName(false)
				.setIsAddIfNotExists(true).setIsUrlEncoded(false).setIsUrlDecoded(true).setAliases("aka");

		assertEquals("name", builder.getName());
		assertEquals("value", builder.getValue());
		assertEquals("extract", builder.getExtractName());
		assertEquals("from", builder.getGrepFromString());
		assertEquals("to", builder.getGrepToString());
		assertTrue(builder.isRemove());
		assertTrue(builder.isAutoExtract());
		assertTrue(builder.isStaticValue());
		assertTrue(builder.isFromToString());
		assertTrue(builder.isPromptForInput());
		assertEquals(EnumSet.of(TokenLocation.URL), builder.getTokenLocationSet());
		assertEquals(EnumSet.of(AutoExtractLocation.JSON), builder.getAutoExtractLocationSet());
		assertEquals(EnumSet.of(FromToExtractLocation.TEXT), builder.getFromToExtractLocationSet());
		assertFalse(builder.isCaseSensitiveTokenName());
		assertTrue(builder.isAddIfNotExists());
		assertFalse(builder.isUrlEncoded());
		assertTrue(builder.isUrlDecoded());
		assertEquals("aka", builder.getAliases());
	}

	@Test
	public void buildCreatesTokenFromBuilder() {
		Token token = new TokenBuilder().setName("n").setValue("v").build();
		assertEquals("n", token.getName());
		assertEquals("v", token.getValue());
	}
}
