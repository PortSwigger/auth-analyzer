package com.protect7.authanalyzer.filter;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

import com.protect7.authanalyzer.gui.util.HintCheckBox;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.AbstractTest;

public class InScopeFilterTest extends AbstractTest {

	private HintCheckBox button;

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		button = new HintCheckBox("Test");
	}

	@Test
	public void filtersOutOfScopeRequestsWhenSelected() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).scopeInScope[0] = false;
		InScopeFilter filter = new InScopeFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);

		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 80, false),
				ByteArray.byteArray("GET http://example.com/ HTTP/1.1\r\n\r\n".getBytes()));
		assertTrue(filter.filterRequest(ToolType.PROXY, request, null));
	}

	@Test
	public void passesInScopeRequestsWhenSelected() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).scopeInScope[0] = true;
		InScopeFilter filter = new InScopeFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);

		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 80, false),
				ByteArray.byteArray("GET http://example.com/ HTTP/1.1\r\n\r\n".getBytes()));
		assertFalse(filter.filterRequest(ToolType.PROXY, request, null));
	}

	@Test
	public void passesEverythingWhenUnselected() {
		((StubMontoyaApi) AuthAnalyzerExtension.api).scopeInScope[0] = false;
		InScopeFilter filter = new InScopeFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(false);

		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 80, false),
				ByteArray.byteArray("GET http://example.com/ HTTP/1.1\r\n\r\n".getBytes()));
		assertFalse(filter.filterRequest(ToolType.PROXY, request, null));
	}
}
