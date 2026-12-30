package idp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/telemetry"
)

func TestNewAuthentikManager(t *testing.T) {
	type test struct {
		name                 string
		inputConfig          AuthentikClientConfig
		assertErrFunc        require.ErrorAssertionFunc
		assertErrFuncMessage string
	}

	defaultTestConfig := AuthentikClientConfig{
		ClientID:      "client_id",
		Username:      "username",
		Password:      "password",
		TokenEndpoint: "https://localhost:8080/application/o/token/",
		Issuer:        "https://localhost:8080/application/o/netbird/",
		GrantType:     "client_credentials",
	}

	testCase1 := test{
		name:                 "Good Configuration",
		inputConfig:          defaultTestConfig,
		assertErrFunc:        require.NoError,
		assertErrFuncMessage: "shouldn't return error",
	}

	testCase2Config := defaultTestConfig
	testCase2Config.ClientID = ""

	testCase2 := test{
		name:                 "Missing ClientID Configuration",
		inputConfig:          testCase2Config,
		assertErrFunc:        require.Error,
		assertErrFuncMessage: "should return error when field empty",
	}

	testCase3Config := defaultTestConfig
	testCase3Config.Username = ""

	testCase3 := test{
		name:                 "Missing Username Configuration",
		inputConfig:          testCase3Config,
		assertErrFunc:        require.Error,
		assertErrFuncMessage: "should return error when field empty",
	}

	testCase4Config := defaultTestConfig
	testCase4Config.Password = ""

	testCase4 := test{
		name:                 "Missing Password Configuration",
		inputConfig:          testCase4Config,
		assertErrFunc:        require.Error,
		assertErrFuncMessage: "should return error when field empty",
	}

	testCase5Config := defaultTestConfig
	testCase5Config.GrantType = ""

	testCase5 := test{
		name:                 "Missing GrantType Configuration",
		inputConfig:          testCase5Config,
		assertErrFunc:        require.Error,
		assertErrFuncMessage: "should return error when field empty",
	}

	testCase6Config := defaultTestConfig
	testCase6Config.Issuer = ""

	testCase6 := test{
		name:                 "Missing Issuer Configuration",
		inputConfig:          testCase6Config,
		assertErrFunc:        require.Error,
		assertErrFuncMessage: "should return error when field empty",
	}

	for _, testCase := range []test{testCase1, testCase2, testCase3, testCase4, testCase5, testCase6} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewAuthentikManager(testCase.inputConfig, &telemetry.MockAppMetrics{})
			testCase.assertErrFunc(t, err, testCase.assertErrFuncMessage)
		})
	}
}

func TestAuthentikRequestJWTToken(t *testing.T) {
	type requestJWTTokenTest struct {
		name                    string
		inputCode               int
		inputRespBody           string
		helper                  ManagerHelper
		expectedFuncExitErrDiff error
		expectedToken           string
	}
	exp := 5
	token := newTestJWT(t, exp)

	requestJWTTokenTesttCase1 := requestJWTTokenTest{
		name:          "Good JWT Response",
		inputCode:     200,
		inputRespBody: fmt.Sprintf("{\"access_token\":\"%s\",\"scope\":\"read:users\",\"expires_in\":%d,\"token_type\":\"Bearer\"}", token, exp),
		helper:        JsonParser{},
		expectedToken: token,
	}
	requestJWTTokenTestCase2 := requestJWTTokenTest{
		name:                    "Request Bad Status Code",
		inputCode:               400,
		inputRespBody:           "{}",
		helper:                  JsonParser{},
		expectedFuncExitErrDiff: fmt.Errorf("unable to get authentik token, statusCode 400"),
		expectedToken:           "",
	}

	for _, testCase := range []requestJWTTokenTest{requestJWTTokenTesttCase1, requestJWTTokenTestCase2} {
		t.Run(testCase.name, func(t *testing.T) {

			jwtReqClient := mockHTTPClient{
				resBody: testCase.inputRespBody,
				code:    testCase.inputCode,
			}
			config := AuthentikClientConfig{}

			creds := AuthentikCredentials{
				clientConfig: config,
				httpClient:   &jwtReqClient,
				helper:       testCase.helper,
			}

			resp, err := creds.requestJWTToken(context.Background())
			if err != nil {
				if testCase.expectedFuncExitErrDiff != nil {
					assert.EqualError(t, err, testCase.expectedFuncExitErrDiff.Error(), "errors should be the same")
				} else {
					t.Fatal(err)
				}
			} else {
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				assert.NoError(t, err, "unable to read the response body")

				jwtToken := JWTToken{}
				err = testCase.helper.Unmarshal(body, &jwtToken)
				assert.NoError(t, err, "unable to parse the json input")

				assert.Equalf(t, testCase.expectedToken, jwtToken.AccessToken, "two tokens should be the same")
			}
		})
	}
}

func TestAuthentikParseRequestJWTResponse(t *testing.T) {
	type parseRequestJWTResponseTest struct {
		name                 string
		inputRespBody        string
		helper               ManagerHelper
		expectedToken        string
		expectedExpiresIn    int
		assertErrFunc        assert.ErrorAssertionFunc
		assertErrFuncMessage string
	}

	exp := 100
	token := newTestJWT(t, exp)

	parseRequestJWTResponseTestCase1 := parseRequestJWTResponseTest{
		name:                 "Parse Good JWT Body",
		inputRespBody:        fmt.Sprintf("{\"access_token\":\"%s\",\"scope\":\"read:users\",\"expires_in\":%d,\"token_type\":\"Bearer\"}", token, exp),
		helper:               JsonParser{},
		expectedToken:        token,
		expectedExpiresIn:    exp,
		assertErrFunc:        assert.NoError,
		assertErrFuncMessage: "no error was expected",
	}
	parseRequestJWTResponseTestCase2 := parseRequestJWTResponseTest{
		name:                 "Parse Bad json JWT Body",
		inputRespBody:        "",
		helper:               JsonParser{},
		expectedToken:        "",
		expectedExpiresIn:    0,
		assertErrFunc:        assert.Error,
		assertErrFuncMessage: "json error was expected",
	}

	for _, testCase := range []parseRequestJWTResponseTest{parseRequestJWTResponseTestCase1, parseRequestJWTResponseTestCase2} {
		t.Run(testCase.name, func(t *testing.T) {
			rawBody := io.NopCloser(strings.NewReader(testCase.inputRespBody))
			config := AuthentikClientConfig{}

			creds := AuthentikCredentials{
				clientConfig: config,
				helper:       testCase.helper,
			}
			jwtToken, err := creds.parseRequestJWTResponse(rawBody)
			testCase.assertErrFunc(t, err, testCase.assertErrFuncMessage)

			assert.Equalf(t, testCase.expectedToken, jwtToken.AccessToken, "two tokens should be the same")
			assert.Equalf(t, testCase.expectedExpiresIn, jwtToken.ExpiresIn, "the two expire times should be the same")
		})
	}
}

func TestAuthentikJwtStillValid(t *testing.T) {
	type jwtStillValidTest struct {
		name           string
		inputTime      time.Time
		expectedResult bool
		message        string
	}

	jwtStillValidTestCase1 := jwtStillValidTest{
		name:           "JWT still valid",
		inputTime:      time.Now().Add(10 * time.Second),
		expectedResult: true,
		message:        "should be true",
	}
	jwtStillValidTestCase2 := jwtStillValidTest{
		name:           "JWT is invalid",
		inputTime:      time.Now(),
		expectedResult: false,
		message:        "should be false",
	}

	for _, testCase := range []jwtStillValidTest{jwtStillValidTestCase1, jwtStillValidTestCase2} {
		t.Run(testCase.name, func(t *testing.T) {
			config := AuthentikClientConfig{}

			creds := AuthentikCredentials{
				clientConfig: config,
			}
			creds.jwtToken.expiresInTime = testCase.inputTime

			assert.Equalf(t, testCase.expectedResult, creds.jwtStillValid(), testCase.message)
		})
	}
}

func TestAuthentikAuthenticate(t *testing.T) {
	type authenticateTest struct {
		name                    string
		inputCode               int
		inputResBody            string
		inputExpireToken        time.Time
		helper                  ManagerHelper
		expectedFuncExitErrDiff error
		expectedCode            int
		expectedToken           string
	}
	exp := 5
	token := newTestJWT(t, exp)

	authenticateTestCase1 := authenticateTest{
		name:                    "Get Cached token",
		inputExpireToken:        time.Now().Add(30 * time.Second),
		helper:                  JsonParser{},
		expectedFuncExitErrDiff: nil,
		expectedCode:            200,
		expectedToken:           "",
	}

	authenticateTestCase2 := authenticateTest{
		name:          "Get Good JWT Response",
		inputCode:     200,
		inputResBody:  fmt.Sprintf("{\"access_token\":\"%s\",\"scope\":\"read:users\",\"expires_in\":%d,\"token_type\":\"Bearer\"}", token, exp),
		helper:        JsonParser{},
		expectedCode:  200,
		expectedToken: token,
	}

	authenticateTestCase3 := authenticateTest{
		name:                    "Get Bad Status Code",
		inputCode:               400,
		inputResBody:            "{}",
		helper:                  JsonParser{},
		expectedFuncExitErrDiff: fmt.Errorf("unable to get authentik token, statusCode 400"),
		expectedCode:            200,
		expectedToken:           "",
	}

	for _, testCase := range []authenticateTest{authenticateTestCase1, authenticateTestCase2, authenticateTestCase3} {
		t.Run(testCase.name, func(t *testing.T) {

			jwtReqClient := mockHTTPClient{
				resBody: testCase.inputResBody,
				code:    testCase.inputCode,
			}
			config := AuthentikClientConfig{}

			creds := AuthentikCredentials{
				clientConfig: config,
				httpClient:   &jwtReqClient,
				helper:       testCase.helper,
			}
			creds.jwtToken.expiresInTime = testCase.inputExpireToken

			_, err := creds.Authenticate(context.Background())
			if err != nil {
				if testCase.expectedFuncExitErrDiff != nil {
					assert.EqualError(t, err, testCase.expectedFuncExitErrDiff.Error(), "errors should be the same")
				} else {
					t.Fatal(err)
				}
			}

			assert.Equalf(t, testCase.expectedToken, creds.jwtToken.AccessToken, "two tokens should be the same")
		})
	}
}

// authentikUserJSON is a user as returned by servers older than the API client: it lacks
// fields the generated models require, such as password_locked and last_updated.
func authentikUserJSON(pk int, name, email string) string {
	return fmt.Sprintf(`{"pk":%d,"username":%q,"name":%q,"is_active":true,"last_login":null,`+
		`"is_superuser":false,"groups":[],"groups_obj":[],"email":%s,"avatar":"","attributes":{},`+
		`"uid":"uid-%d","path":"users"}`, pk, name, name, email, pk)
}

func newTestAuthentikManager(t *testing.T) *AuthentikManager {
	t.Helper()

	token := newTestJWT(t, 3600)
	page := func(next int, users ...string) string {
		return fmt.Sprintf(`{"pagination":{"next":%d,"previous":0,"count":2,"current":1,"total_pages":2,`+
			`"start_index":1,"end_index":1},"results":[%s]}`, next, strings.Join(users, ","))
	}
	alice := authentikUserJSON(1, "Alice", `"alice@example.com"`)
	noEmail := authentikUserJSON(2, "Service", "null")

	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, err := w.Write([]byte(body))
		assert.NoError(t, err)
	}
	authorized := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("POST /application/o/token/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, token))
	})
	mux.HandleFunc("GET /api/v3/core/users/{$}", authorized(func(w http.ResponseWriter, r *http.Request) {
		switch q := r.URL.Query(); {
		case q.Get("email") == "alice@example.com", q.Get("page") == "1":
			next := 0
			if q.Get("page") == "1" {
				next = 2
			}
			writeJSON(w, page(next, alice))
		case q.Get("page") == "2":
			writeJSON(w, page(0, noEmail))
		default:
			writeJSON(w, page(0))
		}
	}))
	mux.HandleFunc("GET /api/v3/core/users/1/", authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, alice)
	}))
	mux.HandleFunc("GET /api/v3/core/users/3/", authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"pk":3,"name":`)
	}))
	mux.HandleFunc("GET /api/v3/core/users/4/", authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, alice+"broken")
	}))
	mux.HandleFunc("GET /api/v3/core/users/5/", authorized(func(w http.ResponseWriter, _ *http.Request) {
		// Promise more bytes than are sent, so the client fails reading the body.
		w.Header().Set("Content-Length", strconv.Itoa(len(alice)+10))
		writeJSON(w, alice)
	}))
	mux.HandleFunc("DELETE /api/v3/core/users/1/", authorized(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	manager, err := NewAuthentikManager(AuthentikClientConfig{
		Issuer:        server.URL + "/application/o/netbird/",
		ClientID:      "client",
		Username:      "user",
		Password:      "password",
		TokenEndpoint: server.URL + "/application/o/token/",
		GrantType:     "client_credentials",
	}, nil)
	require.NoError(t, err)
	return manager
}

func TestAuthentikManagerUsers(t *testing.T) {
	ctx := context.Background()
	manager := newTestAuthentikManager(t)
	alice := &UserData{ID: "1", Name: "Alice", Email: "alice@example.com"}

	t.Run("get by ID", func(t *testing.T) {
		user, err := manager.GetUserDataByID(ctx, "1", AppMetadata{WTAccountID: "account"})
		require.NoError(t, err)
		assert.Equal(t, &UserData{
			ID: "1", Name: "Alice", Email: "alice@example.com",
			AppMetadata: AppMetadata{WTAccountID: "account"},
		}, user, "user should be read from an older server's response")
	})

	t.Run("get missing user", func(t *testing.T) {
		_, err := manager.GetUserDataByID(ctx, "404", AppMetadata{})
		assert.Error(t, err)
	})

	t.Run("get malformed response", func(t *testing.T) {
		for _, id := range []string{"3", "4", "5"} {
			_, err := manager.GetUserDataByID(ctx, id, AppMetadata{})
			assert.Error(t, err, "malformed response for user %s should fail", id)
		}
	})

	t.Run("get by email", func(t *testing.T) {
		users, err := manager.GetUserByEmail(ctx, "alice@example.com")
		require.NoError(t, err)
		assert.Equal(t, []*UserData{alice}, users, "only the matching user should be returned")
	})

	t.Run("get all follows pagination", func(t *testing.T) {
		accounts, err := manager.GetAllAccounts(ctx)
		require.NoError(t, err)
		assert.Equal(t, []*UserData{alice, {ID: "2", Name: "Service"}}, accounts[UnsetAccountID],
			"users from both pages should be returned, including one without an email")
	})

	t.Run("delete", func(t *testing.T) {
		assert.NoError(t, manager.DeleteUser(ctx, "1"))
		assert.Error(t, manager.DeleteUser(ctx, "404"), "deleting an unknown user should fail")
	})
}
