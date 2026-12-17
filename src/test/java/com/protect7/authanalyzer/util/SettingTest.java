package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.AbstractTest;

public class SettingTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	@Test
	public void getValueAsArrayDefaultsToDefaultValue() {
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals("token", values[0]);
		assertTrue(values.length >= 8);
	}

	@Test
	public void getValueAsArrayReadsPersistedValueAndTrims() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.toString(), " token , code ,");
		String[] values = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
		assertEquals(2, values.length);
		assertEquals("token", values[0]);
		assertEquals("code", values[1]);
	}

	@Test
	public void getValueAsArrayReturnsEmptyForNonArrayType() {
		String[] values = Setting.getValueAsArray(Setting.Item.NUMBER_OF_THREADS);
		assertEquals(0, values.length);
	}

	@Test
	public void getValueAsBooleanReadsPersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString(), "true");
		assertTrue(Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT));
	}

	@Test
	public void getValueAsBooleanFallsBackToDefault() {
		assertTrue(Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)); // default true
		assertFalse(Setting.getValueAsBoolean(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT)); // default false
	}

	@Test
	public void getValueAsBooleanReturnsFalseForNonBooleanType() {
		assertFalse(Setting.getValueAsBoolean(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void getValueAsIntegerReadsPersistedValue() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(),
				"12");
		assertEquals(12, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void getValueAsIntegerFallsBackToDefault() {
		assertEquals(5, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS)); // default 5
	}

	@Test
	public void getValueAsIntegerReturnsMinusOneForNonIntegerType() {
		assertEquals(-1, Setting.getValueAsInteger(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT));
	}

	@Test
	public void getValueAsStringReadsDefault() {
		assertEquals("true", Setting.getValueAsString(Setting.Item.STATUS_SAME_RESPONSE_CODE));
	}

	@Test
	public void setValuePersistsAndIsReadBack() {
		Setting.setValue(Setting.Item.NUMBER_OF_THREADS, "9");
		assertEquals("9", ((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.get(Setting.Item.NUMBER_OF_THREADS.toString()));
		assertEquals(9, Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
	}

	@Test
	public void itemEnumExposesMetadata() {
		assertEquals("5", Setting.Item.NUMBER_OF_THREADS.getDefaultValue());
		assertEquals(Setting.Type.INTEGER, Setting.Item.NUMBER_OF_THREADS.getType());
		assertEquals("Number of Threads (for Request Processing)", Setting.Item.NUMBER_OF_THREADS.getDescription());
		assertEquals(1, Setting.Item.NUMBER_OF_THREADS.getRange().getMinimum());
		assertEquals(50, Setting.Item.NUMBER_OF_THREADS.getRange().getMaximum());
		assertEquals("token,code,user,mail,pass,key,csrf,xsrf",
				Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.getDefaultValue());
		assertEquals(Setting.Type.ARRAY, Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS.getType());
		assertEquals("ARRAY", Setting.Type.ARRAY.toString());
	}
}
