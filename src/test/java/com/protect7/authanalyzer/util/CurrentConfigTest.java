package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;

import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.filter.OnlyProxyFilter;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.TestObjectFactory;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class CurrentConfigTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		resetConfig();
	}

	@After
	public void tearDown() {
		resetConfig();
	}

	private static void resetConfig() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(null);
		config.setRespectResponseCodeForSameStatus(true);
		config.setRespectResponseCodeForSimilarFlag(true);
		config.setDerivationForSimilarStatus(5);
		config.setDropOriginal(false);
		if (config.isRunning()) {
			config.setRunning(false);
		}
	}

	private static Session makeSession(String name) {
		return new Session(name, "", false, "", false, false, null, false, new ArrayList<Token>(),
				new ArrayList<MatchAndReplace>(), null);
	}

	@Test
	public void singletonIdentity() {
		assertEquals(CurrentConfig.getCurrentConfig(), CurrentConfig.getCurrentConfig());
	}

	@Test
	public void requestFiltersRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		config.addRequestFilter(filter);
		assertEquals(1, config.getRequestFilterList().size());
		assertEquals(filter, config.getRequestFilterAt(0));
	}

	@Test
	public void sessionsRoundTripAndLookup() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session first = makeSession("first");
		Session second = makeSession("second");
		config.addSession(first);
		config.addSession(second);
		assertEquals(2, config.getSessions().size());
		assertEquals(first, config.getSessionByName("first"));
		assertEquals(second, config.getSessionByName("second"));
		assertNull(config.getSessionByName("does-not-exist"));
		config.clearSessionList();
		assertTrue(config.getSessions().isEmpty());
	}

	@Test
	public void sessionNamesMustBeUniqueForLookup() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session session = makeSession("same-name");
		config.addSession(session);
		config.addSession(makeSession("same-name"));
		assertEquals(session, config.getSessionByName("same-name"));
	}

	@Test
	public void nextMapIdIncrements() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		int first = config.getNextMapId();
		int second = config.getNextMapId();
		assertEquals(first + 1, second);
	}

	@Test
	public void dropOriginalRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertFalse(config.isDropOriginal());
		config.setDropOriginal(true);
		assertTrue(config.isDropOriginal());
	}

	@Test
	public void statusRespectFlagsRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertTrue(config.isRespectResponseCodeForSameStatus());
		config.setRespectResponseCodeForSameStatus(false);
		assertFalse(config.isRespectResponseCodeForSameStatus());
		config.setRespectResponseCodeForSameStatus(true);

		assertTrue(config.isRespectResponseCodeForSimilarStatus());
		config.setRespectResponseCodeForSimilarFlag(false);
		assertFalse(config.isRespectResponseCodeForSimilarStatus());
		config.setRespectResponseCodeForSimilarFlag(true);

		assertEquals(5, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(11);
		assertEquals(11, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(5);
	}

	@Test
	public void tableModelRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertNull(config.getTableModel());
		RequestTableModel tableModel = new RequestTableModel();
		config.setTableModel(tableModel);
		assertEquals(tableModel, config.getTableModel());
	}

	@Test
	public void clearSessionRequestMapsEmptiesEverySessionMap() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session session = makeSession("s");
		config.addSession(session);

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		com.protect7.authanalyzer.entities.AnalyzerRequestResponse analyzerRequestResponse = new com.protect7.authanalyzer.entities.AnalyzerRequestResponse(
				message, BypassConstants.NA, "info", 200, 0);
		session.putRequestResponse(1, analyzerRequestResponse);
		assertFalse(session.getRequestResponseMap().isEmpty());

		config.clearSessionRequestMaps();
		assertTrue(session.getRequestResponseMap().isEmpty());
	}

	@Test
	public void executorAndControllerProvided() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertNotNull(config.getAnalyzerThreadExecutor());
		assertNotNull(config.getRequestController());
	}

	@Test
	public void setRunningTrueReadsSettingsAndCreatesExecutor() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(), "2");

		config.setRunning(true);
		assertTrue(config.isRunning());
	}

	@Test
	public void setRunningFalseShutsDownExecutorAndResetsState() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.setRunning(true);
		config.setRunning(false);
		assertFalse(config.isRunning());
	}

	@Test
	public void promptsForInputAffectsThreadPoolSize() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Token token = new TokenBuilder().setName("csrf").setIsPromptForInput(true).build();
		Session session = makeSession("prompt");
		session.setTokens(new ArrayList<Token>(java.util.Collections.singletonList(token)));

		config.addSession(session);
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString(), "true");

		config.setRunning(true);
		assertTrue(config.isRunning());
		assertEquals(1, config.getAnalyzerThreadExecutor().getMaximumPoolSize());
	}
}
