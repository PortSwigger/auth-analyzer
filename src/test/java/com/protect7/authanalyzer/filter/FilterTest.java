package com.protect7.authanalyzer.filter;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.gui.util.HintCheckBox;
import com.protect7.authanalyzer.support.AbstractTest;

public class FilterTest extends AbstractTest {

	private HintCheckBox button;

	@Before
	public void setUp() {
		button = new HintCheckBox("Test");
	}

	private HttpRequest makeRequest(String raw) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 80, false),
				ByteArray.byteArray(raw.getBytes()));
	}

	@Test
	public void onlyProxyFilterKeepsProxyAndDropsRepeaterWhenSelected() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
		assertTrue(filter.filterRequest(ToolType.REPEATER, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void onlyProxyFilterAllowsBothWhenUnselected() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(false);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
		assertFalse(filter.filterRequest(ToolType.REPEATER, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void onlyProxyFilterRejectsOtherToolTypesWhenSelected() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);

		assertTrue(filter.filterRequest(ToolType.LOGGER, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void methodFilterFiltersOnMethodMatch() {
		MethodFilter filter = new MethodFilter(1, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"options"});
		button.setSelected(true);

		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("OPTIONS / HTTP/1.1\r\n\r\n"), null));
		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void methodFilterPassesThroughWhenUnselected() {
		MethodFilter filter = new MethodFilter(1, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"options"});
		button.setSelected(false);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("OPTIONS / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void pathFilterFiltersOnPathMatch() {
		PathFilter filter = new PathFilter(2, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"admin"});
		button.setSelected(true);

		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("GET /admin/panel HTTP/1.1\r\n\r\n"), null));
		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /users/list HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void queryFilterFiltersOnQueryMatch() {
		QueryFilter filter = new QueryFilter(3, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"secret"});
		button.setSelected(true);

		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("GET /?token=secret HTTP/1.1\r\n\r\n"), null));
		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /?token=public HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void queryFilterToleratesMissingQuery() {
		QueryFilter filter = new QueryFilter(3, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"secret"});
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /plain HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void statusCodeFilterFiltersOnStatusCodeMatch() {
		StatusCodeFilter filter = new StatusCodeFilter(4, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"304"});
		button.setSelected(true);

		HttpResponse res304 = HttpResponse.httpResponse("HTTP/1.1 304 Not Modified\r\n\r\n");
		HttpResponse res200 = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), res304));
		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), res200));
	}

	@Test
	public void statusCodeFilterToleratesNullResponse() {
		StatusCodeFilter filter = new StatusCodeFilter(4, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET / HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void fileTypeFilterFiltersOnExtension() {
		FileTypeFilter filter = new FileTypeFilter(5, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"css"});
		button.setSelected(true);

		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("GET /style.css HTTP/1.1\r\n\r\n"), null));
		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /index.html HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void filterBaseClassSerializesToJson() {
		OnlyProxyFilter filter = new OnlyProxyFilter(7, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);
		String json = filter.toJson();
		assertTrue(json.contains("\"filterIndex\":7"));
		assertTrue(json.contains("\"isSelected\":true"));

		PathFilter pathFilter = new PathFilter(8, "desc");
		pathFilter.registerOnOffButton(button);
		pathFilter.setFilterStringLiterals(new String[]{"a", "b"});
		String json2 = pathFilter.toJson();
		assertTrue(json2.contains("\"stringLiterals\":[\"a\",\"b\"]"));
	}

	@Test
	public void filterInfoTextUsesDescription() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "A test filter");
		filter.registerOnOffButton(button);
		assertEquals("A test filter", filter.getInfoText());
	}

	@Test
	public void queryFilterIgnoresWhenUnselected() {
		QueryFilter filter = new QueryFilter(3, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"secret"});
		button.setSelected(false);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /?token=secret HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void queryFilterIgnoresWhitespaceOnlyLiteral() {
		QueryFilter filter = new QueryFilter(3, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"  "});
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /?token=secret HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void pathFilterIgnoresWhenUnselected() {
		PathFilter filter = new PathFilter(2, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"admin"});
		button.setSelected(false);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /admin/panel HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void pathFilterIgnoresWhitespaceOnlyLiteral() {
		PathFilter filter = new PathFilter(2, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"  "});
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /admin/panel HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void fileTypeFilterMatchesOnResponseMimeType() {
		FileTypeFilter filter = new FileTypeFilter(5, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"css"});
		button.setSelected(true);

		HttpResponse cssResponse = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nbody");
		assertTrue(filter.filterRequest(ToolType.PROXY, makeRequest("GET /index.html HTTP/1.1\r\n\r\n"), cssResponse));
	}

	@Test
	public void fileTypeFilterIgnoresUnmappedMimeTypeResponse() {
		FileTypeFilter filter = new FileTypeFilter(5, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"css"});
		button.setSelected(true);

		HttpResponse tiffResponse = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: image/tiff\r\n\r\nbody");
		assertFalse(
				filter.filterRequest(ToolType.PROXY, makeRequest("GET /index.html HTTP/1.1\r\n\r\n"), tiffResponse));
	}

	@Test
	public void fileTypeFilterIgnoresEmptyLiteral() {
		FileTypeFilter filter = new FileTypeFilter(5, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{""});
		button.setSelected(true);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /index.css HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void fileTypeFilterIgnoresWhenUnselected() {
		FileTypeFilter filter = new FileTypeFilter(5, "desc");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"css"});
		button.setSelected(false);

		assertFalse(filter.filterRequest(ToolType.PROXY, makeRequest("GET /style.css HTTP/1.1\r\n\r\n"), null));
	}

	@Test
	public void requestFilterResetsFilteredAmountText() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(true);
		filter.filterRequest(ToolType.REPEATER, makeRequest("GET / HTTP/1.1\r\n\r\n"), null);
		assertTrue(button.getText().contains("Filtered: 1"));

		filter.resetFilteredAmount();
		assertFalse(button.getText().contains("Filtered"));
	}

	@Test
	public void requestFilterResetIsSafeWithoutButton() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.resetFilteredAmount(); // must not throw
	}

	@Test
	public void requestFilterSetIsSelectedTogglesButton() {
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		filter.registerOnOffButton(button);
		button.setSelected(false);

		filter.setIsSelected(true);
		assertTrue(button.isSelected());
		filter.setIsSelected(false);
		assertFalse(button.isSelected());
	}

	@Test
	public void requestFilterInfoTextIncludesStringLiterals() {
		PathFilter filter = new PathFilter(0, "A path filter");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"admin", "secret"});

		String text = filter.getInfoText();
		assertTrue(text.contains("A path filter"));
		assertTrue(text.contains("admin, secret"));
	}

	@Test
	public void requestFilterInfoTextWithoutButtonIsEmpty() {
		PathFilter filter = new PathFilter(0, "desc");
		assertEquals("", filter.getInfoText());
	}

	@Test
	public void requestFilterExposesIndexAndDescription() {
		PathFilter filter = new PathFilter(42, "My filter");
		assertEquals(42, filter.getFilterIndex());
		assertEquals("My filter", filter.getDescription());
	}
}
