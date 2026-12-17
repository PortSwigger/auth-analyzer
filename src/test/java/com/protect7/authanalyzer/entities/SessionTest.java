package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.net.URL;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.junit.Test;

import com.google.gson.ExclusionStrategy;
import com.google.gson.FieldAttributes;
import com.protect7.authanalyzer.support.AbstractTest;

public class SessionTest extends AbstractTest {

	private Session makeSession(String name) {
		return new Session(name, "X-Original: 1", false, "X-Remove: 2", false, false, null, false,
				new ArrayList<Token>(), new ArrayList<MatchAndReplace>(), null);
	}

	@Test
	public void constructorAndGetters() throws Exception {
		Session session = makeSession("session-1");
		assertEquals("session-1", session.getName());
		assertEquals("X-Original: 1", session.getHeadersToReplace());
		assertFalse(session.isRemoveHeaders());
		assertEquals("X-Remove: 2", session.getHeadersToRemove());
		assertFalse(session.isFilterRequestsWithSameHeader());
		assertFalse(session.isRestrictToScope());
		assertFalse(session.isTestCors());
		assertEquals(null, session.getScopeUrl());
		assertEquals(0, session.getTabbedPaneRequestIndex());
		assertEquals(0, session.getTabbedPaneResponseIndex());

		session.setHeadersToReplace("X-New: 2");
		assertEquals("X-New: 2", session.getHeadersToReplace());

		session.setRemoveHeaders(true);
		assertTrue(session.isRemoveHeaders());

		session.setHeadersToRemove("X-Remove: 99");
		assertEquals("X-Remove: 99", session.getHeadersToRemove());

		session.setFilterRequestsWithSameHeader(true);
		assertTrue(session.isFilterRequestsWithSameHeader());

		session.setRestrictToScope(true);
		assertTrue(session.isRestrictToScope());

		session.setTestCors(true);
		assertTrue(session.isTestCors());

		session.setTabbedPaneRequestIndex(2);
		assertEquals(2, session.getTabbedPaneRequestIndex());

		session.setTabbedPaneResponseIndex(3);
		assertEquals(3, session.getTabbedPaneResponseIndex());

		session.setScopeUrl(new URL("https://example.com/"));
		assertEquals("https://example.com/", session.getScopeUrl().toString());
	}

	@Test
	public void getTokenByNameReturnsMatchingTokenOrNull() {
		Token token = new TokenBuilder().setName("csrf").setValue("v").build();
		ArrayList<Token> tokens = new ArrayList<Token>();
		tokens.add(token);

		Session session = new Session("name", "", false, "", false, false, null, false, tokens,
				new ArrayList<MatchAndReplace>(), null);

		assertEquals(token, session.getTokenByName("csrf"));
		assertNull(session.getTokenByName("does-not-exist"));
	}

	@Test
	public void requestResponseMapRoundTrip() {
		Session session = makeSession("s");
		AnalyzerRequestResponse analyzer = new AnalyzerRequestResponse(null,
				com.protect7.authanalyzer.util.BypassConstants.NA, "info", -1, -1);
		session.putRequestResponse(1, analyzer);
		assertEquals(analyzer, session.getRequestResponseMap().get(1));
		session.clearRequestResponseMap();
		assertTrue(session.getRequestResponseMap().isEmpty());
	}

	@Test
	public void exclusionStrategySkipsRuntimeOnlyFields() {
		Session session = makeSession("s");
		ExclusionStrategy strategy = session.getExclusionStrategy();

		java.util.Set<String> skippedSessionFields = java.util.Set.of("tabbedPaneRequestIndex",
				"tabbedPaneResponseIndex", "requestResponseMap", "statusPanel");
		for (java.lang.reflect.Field field : Session.class.getDeclaredFields()) {
			FieldAttributes fa = new FieldAttributes(field);
			assertEquals("skip behavior for " + field.getName(), skippedSessionFields.contains(field.getName()),
					strategy.shouldSkipField(fa));
		}

		for (java.lang.reflect.Field field : Token.class.getDeclaredFields()) {
			FieldAttributes fa = new FieldAttributes(field);
			assertEquals("skip behavior for " + field.getName(), field.getName().equals("requestResponse"),
					strategy.shouldSkipField(fa));
		}

		assertFalse(strategy.shouldSkipClass(Session.class));
		assertFalse(strategy.shouldSkipClass(Token.class));
	}
}
