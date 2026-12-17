package com.protect7.authanalyzer.support;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.http.Http;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * In-memory stub of the Burp MontoyaApi used by unit tests. Only the interfaces
 * actually exercised by the tested code are implemented; everything else throws
 * UnsupportedOperationException.
 */
public class StubMontoyaApi implements MontoyaApi {

	public final Map<String, String> preferencesMap = new HashMap<String, String>();
	public final List<String> logOutput = new ArrayList<String>();
	public final List<String> logError = new ArrayList<String>();
	public final List<HttpRequestResponse> siteMapEntries = new ArrayList<HttpRequestResponse>();
	public boolean[] scopeInScope = {true};
	public List<HttpRequestResponse> sendRequestResponses = new ArrayList<HttpRequestResponse>();

	@Override
	public Persistence persistence() {
		return new Persistence() {
			@Override
			public Preferences preferences() {
				return new Preferences() {
					@Override
					public String getString(String name) {
						return preferencesMap.get(name);
					}

					@Override
					public void setString(String name, String value) {
						preferencesMap.put(name, value);
					}

					@Override
					public void deleteString(String name) {
						preferencesMap.remove(name);
					}

					@Override
					public Set<String> stringKeys() {
						return preferencesMap.keySet();
					}

					@Override
					public Boolean getBoolean(String name) {
						return null;
					}

					@Override
					public void setBoolean(String name, boolean value) {
					}

					@Override
					public void deleteBoolean(String name) {
					}

					@Override
					public Set<String> booleanKeys() {
						return null;
					}

					@Override
					public Byte getByte(String name) {
						return null;
					}

					@Override
					public void setByte(String name, byte value) {
					}

					@Override
					public void deleteByte(String name) {
					}

					@Override
					public Set<String> byteKeys() {
						return null;
					}

					@Override
					public Short getShort(String name) {
						return null;
					}

					@Override
					public void setShort(String name, short value) {
					}

					@Override
					public void deleteShort(String name) {
					}

					@Override
					public Set<String> shortKeys() {
						return null;
					}

					@Override
					public Integer getInteger(String name) {
						return null;
					}

					@Override
					public void setInteger(String name, int value) {
					}

					@Override
					public void deleteInteger(String name) {
					}

					@Override
					public Set<String> integerKeys() {
						return null;
					}

					@Override
					public Long getLong(String name) {
						return null;
					}

					@Override
					public void setLong(String name, long value) {
					}

					@Override
					public void deleteLong(String name) {
					}

					@Override
					public Set<String> longKeys() {
						return null;
					}
				};
			}

			@Override
			public burp.api.montoya.persistence.PersistedObject extensionData() {
				throw new UnsupportedOperationException();
			}
		};
	}

	@Override
	public Logging logging() {
		return new Logging() {
			@Override
			public PrintStream output() {
				return System.out;
			}

			@Override
			public PrintStream error() {
				return System.err;
			}

			@Override
			public void logToOutput(String message) {
				logOutput.add(message == null ? "<null>" : message);
			}

			@Override
			public void logToOutput(Object message) {
				logOutput.add(message == null ? "<null>" : String.valueOf(message));
			}

			@Override
			public void logToError(String message) {
				logError.add(message == null ? "<null>" : message);
			}

			@Override
			public void logToError(String message, Throwable throwable) {
				logError.add(message + ": " + throwable);
			}

			@Override
			public void logToError(Throwable throwable) {
				logError.add(String.valueOf(throwable));
			}

			@Override
			public void raiseDebugEvent(String message) {
			}

			@Override
			public void raiseInfoEvent(String message) {
			}

			@Override
			public void raiseErrorEvent(String message) {
			}

			@Override
			public void raiseCriticalEvent(String message) {
			}
		};
	}

	@Override
	public SiteMap siteMap() {
		return new SiteMap() {
			@Override
			public List<HttpRequestResponse> requestResponses(burp.api.montoya.sitemap.SiteMapFilter filter) {
				return new ArrayList<HttpRequestResponse>(siteMapEntries);
			}

			@Override
			public List<HttpRequestResponse> requestResponses() {
				return new ArrayList<HttpRequestResponse>(siteMapEntries);
			}

			@Override
			public List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues(
					burp.api.montoya.sitemap.SiteMapFilter filter) {
				return new ArrayList<burp.api.montoya.scanner.audit.issues.AuditIssue>();
			}

			@Override
			public List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues() {
				return new ArrayList<burp.api.montoya.scanner.audit.issues.AuditIssue>();
			}

			@Override
			public void add(HttpRequestResponse httpRequestResponse) {
				siteMapEntries.add(httpRequestResponse);
			}

			@Override
			public void add(burp.api.montoya.scanner.audit.issues.AuditIssue auditIssue) {
			}
		};
	}

	@Override
	public Scope scope() {
		return new Scope() {
			@Override
			public boolean isInScope(String url) {
				return scopeInScope[0];
			}

			@Override
			public void includeInScope(String url) {
			}

			@Override
			public void excludeFromScope(String url) {
			}

			@Override
			public Registration registerScopeChangeHandler(burp.api.montoya.scope.ScopeChangeHandler handler) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}
		};
	}

	@Override
	public Http http() {
		return new Http() {
			@Override
			public Registration registerHttpHandler(burp.api.montoya.http.handler.HttpHandler handler) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}

			@Override
			public Registration registerSessionHandlingAction(
					burp.api.montoya.http.sessions.SessionHandlingAction action) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request) {
				if (sendRequestResponses.isEmpty()) {
					return HttpRequestResponse.httpRequestResponse(request, null);
				}
				HttpRequestResponse response = sendRequestResponses.remove(0);
				return response;
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.HttpMode httpMode) {
				return sendRequest(request);
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.HttpMode httpMode,
					String sessionInfo) {
				return sendRequest(request);
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.RequestOptions options) {
				return sendRequest(request);
			}

			@Override
			public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests) {
				return new ArrayList<HttpRequestResponse>();
			}

			@Override
			public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests,
					burp.api.montoya.http.HttpMode httpMode) {
				return new ArrayList<HttpRequestResponse>();
			}

			@Override
			public burp.api.montoya.http.execution.RequestExecutionEngine createRequestEngine() {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.execution.RequestExecutionEngine createRequestEngine(
					burp.api.montoya.http.execution.RequestEngineOptions options) {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.message.responses.analysis.ResponseKeywordsAnalyzer createResponseKeywordsAnalyzer(
					List<String> keywords) {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.message.responses.analysis.ResponseVariationsAnalyzer createResponseVariationsAnalyzer() {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.sessions.CookieJar cookieJar() {
				throw new UnsupportedOperationException();
			}
		};
	}

	@Override
	public Extension extension() {
		return new Extension() {
			@Override
			public void setName(String name) {
			}

			@Override
			public String filename() {
				return "AuthAnalyzer-dev-jar-with-dependencies.jar";
			}

			@Override
			public boolean isBapp() {
				return false;
			}

			@Override
			public void unload() {
			}

			@Override
			public Registration registerUnloadingHandler(burp.api.montoya.extension.ExtensionUnloadingHandler handler) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}
		};
	}

	// Remaining methods are not exercised by the tested code.

	@Override
	public burp.api.montoya.ai.Ai ai() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.bambda.Bambda bambda() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.burpsuite.BurpSuite burpSuite() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.collaborator.Collaborator collaborator() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.comparer.Comparer comparer() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.decoder.Decoder decoder() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.intruder.Intruder intruder() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.organizer.Organizer organizer() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.project.Project project() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.proxy.Proxy proxy() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.repeater.Repeater repeater() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.scanner.Scanner scanner() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.ui.UserInterface userInterface() {
		return new burp.api.montoya.ui.UserInterface() {
			@Override
			public burp.api.montoya.ui.menu.MenuBar menuBar() {
				throw new UnsupportedOperationException();
			}

			@Override
			public Registration registerSuiteTab(String name, java.awt.Component tab) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}

			@Override
			public Registration registerContextMenuItemsProvider(
					burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider provider) {
				return new Registration() {
					@Override
					public void deregister() {
					}

					@Override
					public boolean isRegistered() {
						return true;
					}
				};
			}

			@Override
			public Registration registerHttpRequestEditorProvider(
					burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHttpResponseEditorProvider(
					burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerWebSocketMessageEditorProvider(
					burp.api.montoya.ui.editor.extension.WebSocketMessageEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKeyContext context, String keyName,
					burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKey hotKey,
					burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKeyContext context,
					burp.api.montoya.ui.hotkey.HotKey hotKey, burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerSettingsPanel(burp.api.montoya.ui.settings.SettingsPanel settingsPanel) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.RawEditor createRawEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.WebSocketMessageEditor createWebSocketMessageEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.HttpRequestEditor createHttpRequestEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.HttpResponseEditor createHttpResponseEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				throw new UnsupportedOperationException();
			}
			@Override
			public void openSettingsWindow() {
				throw new UnsupportedOperationException();
			}
			@Override
			public void applyThemeToComponent(java.awt.Component component) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.Theme currentTheme() {
				throw new UnsupportedOperationException();
			}
			@Override
			public java.awt.Font currentEditorFont() {
				throw new UnsupportedOperationException();
			}
			@Override
			public java.awt.Font currentDisplayFont() {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.swing.SwingUtils swingUtils() {
				throw new UnsupportedOperationException();
			}
		};
	}

	@Override
	public burp.api.montoya.utilities.Utilities utilities() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.websocket.WebSockets websockets() {
		throw new UnsupportedOperationException();
	}
}
