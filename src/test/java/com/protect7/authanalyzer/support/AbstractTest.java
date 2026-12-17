package com.protect7.authanalyzer.support;

import org.junit.BeforeClass;

/**
 * Base class for unit tests that construct Burp Montoya API objects. Installs
 * the in-memory test factory once per test class.
 */
public abstract class AbstractTest {

	@BeforeClass
	public static void bootstrapMontoyaFactory() {
		TestObjectFactory.install();
	}
}
