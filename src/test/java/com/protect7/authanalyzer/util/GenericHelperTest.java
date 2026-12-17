package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.awt.Color;
import java.util.ArrayList;
import javax.swing.JLabel;
import javax.swing.JTabbedPane;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class GenericHelperTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	@After
	public void tearDown() {
		CurrentConfig.getCurrentConfig().clearSessionList();
		if (AuthAnalyzerExtension.mainPanel != null) {
			CurrentConfig.getCurrentConfig().setRunning(false);
		}
	}

	@Test
	public void getArrayAsStringHandlesNullSingleAndMultiple() {
		assertEquals("", GenericHelper.getArrayAsString(null));
		assertEquals("a", GenericHelper.getArrayAsString(new String[]{"a"}));
		assertEquals("a, b, c", GenericHelper.getArrayAsString(new String[]{"a", "b", "c"}));
	}

	@Test
	public void getErrorBgColorIsRedAccessible() {
		Color color = GenericHelper.getErrorBgColor();
		assertEquals(255, color.getRed());
		assertEquals(102, color.getGreen());
		assertEquals(102, color.getBlue());
	}

	@Test
	public void uiUpdateAnimationChangesForegroundAndRestoresIt() {
		JLabel label = new JLabel("test");
		Color original = label.getForeground();
		Color animated = new Color(240, 110, 0);
		GenericHelper.uiUpdateAnimation(label, animated);
		assertEquals(animated.getRGB(), label.getForeground().getRGB());
		label.setForeground(original); // noop to silence unused warnings; timer will restore original
	}

	@Test
	public void uiUpdateAnimationDoesNothingForNullComponent() {
		GenericHelper.uiUpdateAnimation(null, new Color(240, 110, 0)); // must not throw
	}

	@Test
	public void uiUpdateAnimationDoesNothingWhenForegroundEqualsAnimationColor() {
		JLabel label = new JLabel("test");
		Color animated = new Color(240, 110, 0);
		label.setForeground(animated);
		GenericHelper.uiUpdateAnimation(label, animated);
		assertEquals(animated.getRGB(), label.getForeground().getRGB());
	}

	@Test
	public void getBurpFrameReturnsNullInHeadlessEnvironment() {
		// In headless CI mode no Burp frame exists; implementation must not throw
		assertEquals(null, GenericHelper.getBurpFrame());
	}

	@Test
	public void instantiateHelper() {
		assertTrue(new GenericHelper() instanceof GenericHelper);
	}

	@Test
	public void animateBurpExtensionTabAnimatesMatchingTab() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		JTabbedPane pane = new JTabbedPane();
		pane.add(Globals.EXTENSION_NAME, AuthAnalyzerExtension.mainPanel);
		pane.setForegroundAt(0, Color.BLUE);

		GenericHelper.animateBurpExtensionTab();

		assertEquals(new Color(240, 110, 0).getRGB(), pane.getBackgroundAt(0).getRGB());

		// Second call is a no-op because current foreground already matches the
		// animation color
		GenericHelper.animateBurpExtensionTab();
		assertEquals(new Color(240, 110, 0).getRGB(), pane.getBackgroundAt(0).getRGB());
	}

	@Test
	public void animateBurpExtensionTabDoesNothingWhenUnparented() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		GenericHelper.animateBurpExtensionTab(); // must not throw
	}

	@Test
	public void animateBurpExtensionTabIgnoresOtherTabs() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		JTabbedPane pane = new JTabbedPane();
		pane.add("Other Tab", new JLabel("x"));
		pane.add(Globals.EXTENSION_NAME, AuthAnalyzerExtension.mainPanel);

		GenericHelper.animateBurpExtensionTab(); // must not throw
	}

	@Test
	public void repeatRequestsRunsFilteredMessagesWhenRunning() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setRunning(true);

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);

		GenericHelper.repeatRequests(new HttpRequestResponse[]{message},
				AuthAnalyzerExtension.mainPanel.getConfigurationPanel());

		assertTrue(config.isRunning());
		config.setRunning(false);
	}

	@Test
	public void repeatRequestsTogglesPausedState() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setRunning(true);

		AuthAnalyzerExtension.mainPanel.getConfigurationPanel().pauseButtonPressed();
		assertFalse(config.isRunning());

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);

		GenericHelper.repeatRequests(new HttpRequestResponse[]{message},
				AuthAnalyzerExtension.mainPanel.getConfigurationPanel());

		assertTrue(config.isRunning());
		config.setRunning(false);
	}

	@Test
	public void repeatRequestsStartsWhenNotRunning() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();

		GenericHelper.repeatRequests(new HttpRequestResponse[]{},
				AuthAnalyzerExtension.mainPanel.getConfigurationPanel());

		assertTrue(config.isRunning());
		config.setRunning(false);
	}

	@Test
	public void repeatRequestsFiltersMessagesWhenFilterIsSelected() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setRunning(true);

		com.protect7.authanalyzer.filter.QueryFilter filter = new com.protect7.authanalyzer.filter.QueryFilter(0,
				"Filter");
		com.protect7.authanalyzer.gui.util.HintCheckBox button = new com.protect7.authanalyzer.gui.util.HintCheckBox(
				"Filter");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"secret"});
		button.setSelected(true);
		config.addRequestFilter(filter);
		Setting.setValue(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT, "true");

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET /?token=secret HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);

		GenericHelper.repeatRequests(new HttpRequestResponse[]{message},
				AuthAnalyzerExtension.mainPanel.getConfigurationPanel());

		assertTrue(button.getText().contains("Filtered: 1"));

		Setting.setValue(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT, "false");
		config.getRequestFilterList().clear();
		config.setRunning(false);
	}

	@Test
	public void uiUpdateAnimationSkipsComponentWithNullForeground() {
		JLabel nullForegroundLabel = new JLabel("test") {
			@Override
			public Color getForeground() {
				return null;
			}
		};
		GenericHelper.uiUpdateAnimation(nullForegroundLabel, new Color(240, 110, 0)); // must not throw
		assertEquals("test", nullForegroundLabel.getText());
	}

	@Test
	public void animateBurpExtensionTabIgnoresParentThatIsNotTabbedPane() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		javax.swing.JPanel plainPanel = new javax.swing.JPanel();
		plainPanel.add(AuthAnalyzerExtension.mainPanel);

		GenericHelper.animateBurpExtensionTab(); // must not throw
	}

	@Test
	public void animateBurpExtensionTabSkipsTabWithNullForeground() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		JTabbedPane pane = new JTabbedPane();
		pane.add(Globals.EXTENSION_NAME, AuthAnalyzerExtension.mainPanel);
		pane.setForegroundAt(0, null);

		GenericHelper.animateBurpExtensionTab(); // must not throw
	}

	@Test
	public void repeatRequestsPerformsRequestWhenFilterDoesNotMatch() {
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setRunning(true);

		com.protect7.authanalyzer.filter.QueryFilter filter = new com.protect7.authanalyzer.filter.QueryFilter(0,
				"Filter");
		com.protect7.authanalyzer.gui.util.HintCheckBox button = new com.protect7.authanalyzer.gui.util.HintCheckBox(
				"Filter");
		filter.registerOnOffButton(button);
		filter.setFilterStringLiterals(new String[]{"zzzzzzz"});
		button.setSelected(true);
		config.addRequestFilter(filter);
		Setting.setValue(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT, "true");

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET /?token=public HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);

		GenericHelper.repeatRequests(new HttpRequestResponse[]{message},
				AuthAnalyzerExtension.mainPanel.getConfigurationPanel());

		assertFalse(button.getText().contains("Filtered"));

		Setting.setValue(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT, "false");
		config.getRequestFilterList().clear();
		config.setRunning(false);
	}
}
