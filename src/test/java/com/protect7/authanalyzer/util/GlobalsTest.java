package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class GlobalsTest {

	@Test
	public void constantsAreInitialized() {
		assertEquals("2.0.0", Globals.VERSION);
		assertEquals("Auth Analyzer", Globals.EXTENSION_NAME);
		assertEquals("$$", Globals.INSERTION_POINT_IDENTIFIER);
		assertFalse(Globals.URL_GITHUB_PARAMETER_HELP.isEmpty());
		assertFalse(Globals.URL_GITHUB_ISSUE.isEmpty());
		assertFalse(Globals.URL_GITHUB_README.isEmpty());
		assertTrue(Globals.URL_GITHUB_README.startsWith("https://"));
	}

	@Test
	public void instantiateGlobalsAndReadConstants() {
		Globals globals = new Globals();
		assertNotNull(globals);
		assertFalse(Globals.URL_GITHUB_ISSUE.isEmpty());
	}
}
