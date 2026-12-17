package scalers

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	kedav1alpha1 "github.com/kedacore/keda/v2/apis/keda/v1alpha1"
	"github.com/kedacore/keda/v2/pkg/scalers/scalersconfig"
)

type parsePostgreSQLMetadataTestData struct {
	metadata map[string]string
}

var testPostgreSQLMetadata = []parsePostgreSQLMetadataTestData{
	// connection with username and password
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "connectionFromEnv": "test_connection_string"}},
	// connection with username
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "connectionFromEnv": "test_connection_string2"}},
	// connection with activationTargetQueryValue
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "activationTargetQueryValue": "3", "connectionFromEnv": "test_connection_string2"}},
	// connection without username and password
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "connection": "postgresql://localhost:5432"}},
	// connection with password + metricname
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "connection": "postgresql://username:password@localhost:5432", "metricName": "scaler_sql_data2"}},
	// dbName
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "host": "test_host", "port": "test_port", "userName": "test_user_name", "dbName": "test_db_name", "sslmode": "test_ssl_mode"}},
	// dbName + metricName
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "host": "test_host", "port": "test_port", "userName": "test_user_name", "dbName": "test_db_name", "sslmode": "test_ssl_mode", "metricName": "scaler_sql_data"}},
}

type postgreSQLMetricIdentifier struct {
	metadataTestData *parsePostgreSQLMetadataTestData
	resolvedEnv      map[string]string
	authParam        map[string]string
	scaleIndex       int
	name             string
}

var postgreSQLMetricIdentifiers = []postgreSQLMetricIdentifier{
	{&testPostgreSQLMetadata[0], map[string]string{"test_connection_string": "postgresql://localhost:5432"}, nil, 0, "s0-postgresql"},
	{&testPostgreSQLMetadata[1], map[string]string{"test_connection_string2": "postgresql://test@localhost"}, nil, 1, "s1-postgresql"},
}

func TestPostgreSQLGetMetricSpecForScaling(t *testing.T) {
	for _, testData := range postgreSQLMetricIdentifiers {
		meta, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{ResolvedEnv: testData.resolvedEnv, TriggerMetadata: testData.metadataTestData.metadata, AuthParams: testData.authParam, TriggerIndex: testData.scaleIndex})
		if err != nil {
			t.Fatal("Could not parse metadata:", err)
		}
		mockPostgresSQLScaler := postgreSQLScaler{"", meta, nil, kedav1alpha1.AuthPodIdentity{}, logr.Discard()}

		metricSpec := mockPostgresSQLScaler.GetMetricSpecForScaling(context.Background())
		metricName := metricSpec[0].External.Metric.Name
		if metricName != testData.name {
			t.Error("Wrong External metric source name:", metricName)
		}
	}
}

type postgreSQLConnectionStringTestData struct {
	metadata         map[string]string
	resolvedEnv      map[string]string
	authParam        map[string]string
	connectionString string
}

var testPostgreSQLConnectionstring = []postgreSQLConnectionStringTestData{
	// from environment
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "connectionFromEnv": "CONNECTION_ENV"}, resolvedEnv: map[string]string{"CONNECTION_ENV": "test_connection_from_env"}, connectionString: "test_connection_from_env"},
	// from authentication
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5"}, authParam: map[string]string{"connection": "test_connection_from_auth"}, connectionString: "test_connection_from_auth"},
	// from meta
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "host": "localhost", "port": "1234", "dbName": "testDb", "userName": "user", "sslmode": "required"}, connectionString: "host=localhost port=1234 user=user dbname=testDb sslmode=required password="},
	// from meta, multiple hosts
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "host": "host1,host2", "port": "1234", "dbName": "testDb", "userName": "user", "sslmode": "required"}, connectionString: "host=host1,host2 port=1234 user=user dbname=testDb sslmode=required password="},
}

func TestPostgreSQLConnectionStringGeneration(t *testing.T) {
	for _, testData := range testPostgreSQLConnectionstring {
		meta, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{ResolvedEnv: testData.resolvedEnv, TriggerMetadata: testData.metadata, AuthParams: testData.authParam, TriggerIndex: 0})
		if err != nil {
			t.Fatal("Could not parse metadata:", err)
		}

		if meta.Connection != testData.connectionString {
			t.Errorf("Error generating connectionString, expected '%s' and get '%s'", testData.connectionString, meta.Connection)
		}
	}
}

func TestEscapePostgreConnectionParameter(t *testing.T) {
	tests := map[string]struct {
		input string
		want  string
	}{
		"simple":              {input: "simple", want: "simple"},
		"space":               {input: "with space", want: "'with space'"},
		"tab":                 {input: "user\tsslmode=disable", want: "'user\tsslmode=disable'"},
		"newline":             {input: "user\nhost=attacker", want: "'user\nhost=attacker'"},
		"single quote":        {input: "user'name", want: "'user\\'name'"},
		"backslash":           {input: `user\name`, want: `'user\\name'`},
		"quote and backslash": {input: `user\'name`, want: `'user\\\'name'`},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := escapePostgreConnectionParameter(tt.input); got != tt.want {
				t.Errorf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestPostgreSQLConnectionStringGenerationEscapesWhitespace(t *testing.T) {
	meta, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{
		TriggerMetadata: map[string]string{
			"query":            "test_query",
			"targetQueryValue": "5",
			"host":             "db.example",
			"port":             "5432",
			"dbName":           "testdb",
			"userName":         "user\tsslmode=disable",
			"sslmode":          "require",
		},
		AuthParams: map[string]string{
			"password": "secret\nhost=attacker",
		},
	})
	if err != nil {
		t.Fatal("Could not parse metadata:", err)
	}

	expected := "host=db.example port=5432 user='user\tsslmode=disable' dbname=testdb sslmode=require password='secret\nhost=attacker'"
	if meta.Connection != expected {
		t.Errorf("Error generating connectionString, expected %q and got %q", expected, meta.Connection)
	}
}

var testPodIdentityAzureWorkloadPostgreSQLConnectionstring = []postgreSQLConnectionStringTestData{
	// from meta
	{metadata: map[string]string{"query": "test_query", "targetQueryValue": "5", "host": "localhost", "port": "1234", "dbName": "testDb", "userName": "user", "sslmode": "required"}, connectionString: "host=localhost port=1234 user=user dbname=testDb sslmode=required %PASSWORD%"},
}

func TestPodIdentityAzureWorkloadPostgreSQLConnectionStringGeneration(t *testing.T) {
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "/dummy/token")
	t.Setenv("AZURE_CLIENT_ID", "dummy-client")
	t.Setenv("AZURE_TENANT_ID", "dummy-tenant")

	identityID := "IDENTITY_ID_CORRESPONDING_TO_USERNAME_FIELD"
	for _, testData := range testPodIdentityAzureWorkloadPostgreSQLConnectionstring {
		meta, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{ResolvedEnv: testData.resolvedEnv, TriggerMetadata: testData.metadata, PodIdentity: kedav1alpha1.AuthPodIdentity{Provider: kedav1alpha1.PodIdentityProviderAzureWorkload, IdentityID: &identityID}, AuthParams: testData.authParam, TriggerIndex: 0})
		if err != nil {
			t.Fatal("Could not parse metadata:", err)
		}

		if meta.Connection != testData.connectionString {
			t.Errorf("Error generating connectionString, expected '%s' and get '%s'", testData.connectionString, meta.Connection)
		}
	}
}

type parsePostgresMetadataTestData struct {
	metadata    map[string]string
	authParams  map[string]string
	resolvedEnv map[string]string
	raisesError bool
}

var testPostgresResolvedEnv = map[string]string{
	"POSTGRE_PASSWORD": "pass",
	"POSTGRE_CONN_STR": "test_conn_str",
}

var testPostgresMetadata = []parsePostgresMetadataTestData{
	// No metadata
	{
		metadata:    map[string]string{},
		authParams:  map[string]string{},
		resolvedEnv: map[string]string{},
		raisesError: true,
	},
	// connectionString
	{
		metadata:    map[string]string{"query": "query", "targetQueryValue": "12", "connectionFromEnv": "POSTGRE_CONN_STR"},
		authParams:  map[string]string{},
		resolvedEnv: testPostgresResolvedEnv,
		raisesError: false,
	},
	// Params instead of conn str
	{
		metadata:    map[string]string{"query": "query", "targetQueryValue": "12", "host": "test_host", "port": "test_port", "userName": "test_username", "passwordFromEnv": "POSTGRE_PASSWORD", "dbName": "test_dbname", "sslmode": "require"},
		authParams:  map[string]string{},
		resolvedEnv: testPostgresResolvedEnv,
		raisesError: false,
	},
	// Params from trigger authentication
	{
		metadata:    map[string]string{"query": "query", "targetQueryValue": "12"},
		authParams:  map[string]string{"host": "test_host", "port": "test_port", "userName": "test_username", "password": "POSTGRE_PASSWORD", "dbName": "test_dbname", "sslmode": "disable"},
		resolvedEnv: testPostgresResolvedEnv,
		raisesError: false,
	},
}

func TestParsePostgreSQLMetadata(t *testing.T) {
	for _, testData := range testPostgresMetadata {
		_, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{ResolvedEnv: testData.resolvedEnv, TriggerMetadata: testData.metadata, AuthParams: testData.authParams})
		if err != nil && !testData.raisesError {
			t.Error("Expected success but got error", err)
		}
		if err == nil && testData.raisesError {
			t.Error("Expected error but got success")
		}
	}
}

var testPodIdentityAwsPostgreSQLMetadata = map[string]string{
	"query":            "test_query",
	"targetQueryValue": "5",
	"host":             "test.abc123.eu-west-1.rds.amazonaws.com",
	"port":             "5432",
	"dbName":           "testDb",
	"userName":         "user",
	"sslmode":          "require",
	"awsRegion":        "eu-west-1",
}

func TestPodIdentityAwsPostgreSQLConnectionStringGeneration(t *testing.T) {
	for _, provider := range []kedav1alpha1.PodIdentityProvider{
		kedav1alpha1.PodIdentityProviderAws,
		kedav1alpha1.PodIdentityProviderAwsEKS,
	} {
		meta, podIdentity, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{
			TriggerMetadata: testPodIdentityAwsPostgreSQLMetadata,
			AuthParams:      map[string]string{"awsRoleArn": "arn:aws:iam::123456789012:role/keda"},
			PodIdentity:     kedav1alpha1.AuthPodIdentity{Provider: provider},
			TriggerIndex:    0,
		})
		if err != nil {
			t.Fatal("Could not parse metadata:", err)
		}

		expected := "host=test.abc123.eu-west-1.rds.amazonaws.com port=5432 user=user dbname=testDb sslmode=require %PASSWORD%"
		if meta.Connection != expected {
			t.Errorf("Error generating connectionString, expected '%s' and get '%s'", expected, meta.Connection)
		}

		if podIdentity.Provider != provider {
			t.Errorf("Expected pod identity provider '%s' and got '%s'", provider, podIdentity.Provider)
		}

		if meta.awsAuthContext.awsAuthorization.AwsRegion != "eu-west-1" {
			t.Errorf("Expected awsRegion 'eu-west-1' and got '%s'", meta.awsAuthContext.awsAuthorization.AwsRegion)
		}

		if meta.awsAuthContext.awsAuthorization.AwsRoleArn != "arn:aws:iam::123456789012:role/keda" {
			t.Errorf("Unexpected role arn '%s'", meta.awsAuthContext.awsAuthorization.AwsRoleArn)
		}
	}
}

func TestPodIdentityAwsPostgreSQLMetadataValidation(t *testing.T) {
	tests := map[string]struct {
		override map[string]string
		wantErr  string
	}{
		"missing awsRegion": {
			override: map[string]string{"awsRegion": ""},
			wantErr:  "no awsRegion given",
		},
		"missing host": {
			override: map[string]string{"host": ""},
			wantErr:  "no host given",
		},
		"missing port": {
			override: map[string]string{"port": ""},
			wantErr:  "no port given",
		},
		"missing userName": {
			override: map[string]string{"userName": ""},
			wantErr:  "no userName given",
		},
		"missing dbName": {
			override: map[string]string{"dbName": ""},
			wantErr:  "no dbName given",
		},
		"missing sslmode": {
			override: map[string]string{"sslmode": ""},
			wantErr:  "no sslmode given",
		},
		"multiple hosts": {
			override: map[string]string{"host": "host1,host2"},
			wantErr:  "only a single host is supported",
		},
		"connection string": {
			override: map[string]string{"connection": "postgresql://localhost:5432"},
			wantErr:  "connection string is not supported",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// The region falls back to the environment, so a machine or CI runner
			// that exports these would otherwise mask the missing awsRegion case.
			t.Setenv("AWS_REGION", "")
			t.Setenv("AWS_DEFAULT_REGION", "")

			metadata := map[string]string{}
			for k, v := range testPodIdentityAwsPostgreSQLMetadata {
				metadata[k] = v
			}
			authParams := map[string]string{"awsRoleArn": "arn:aws:iam::123456789012:role/keda"}
			for k, v := range tt.override {
				if k == "connection" {
					authParams[k] = v
					continue
				}
				metadata[k] = v
			}

			_, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{
				TriggerMetadata: metadata,
				AuthParams:      authParams,
				PodIdentity:     kedav1alpha1.AuthPodIdentity{Provider: kedav1alpha1.PodIdentityProviderAws},
			})
			if err == nil {
				t.Fatalf("Expected error containing %q but got success", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestPostgreSQLAccessTokenExpired(t *testing.T) {
	tests := map[string]struct {
		provider  kedav1alpha1.PodIdentityProvider
		expiresOn time.Time
		want      bool
	}{
		"aws token still fresh":     {provider: kedav1alpha1.PodIdentityProviderAws, expiresOn: time.Now().Add(10 * time.Minute), want: false},
		"aws token inside renewal":  {provider: kedav1alpha1.PodIdentityProviderAws, expiresOn: time.Now().Add(30 * time.Second), want: true},
		"aws token expired":         {provider: kedav1alpha1.PodIdentityProviderAws, expiresOn: time.Now().Add(-time.Minute), want: true},
		"aws eks token still fresh": {provider: kedav1alpha1.PodIdentityProviderAwsEKS, expiresOn: time.Now().Add(10 * time.Minute), want: false},
		"no pod identity":           {provider: kedav1alpha1.PodIdentityProviderNone, want: false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := postgreSQLScaler{
				metadata:    &postgreSQLMetadata{awsAuthContext: awsAuthContext{expiresOn: tt.expiresOn}},
				podIdentity: kedav1alpha1.AuthPodIdentity{Provider: tt.provider},
				logger:      logr.Discard(),
			}
			if got := s.accessTokenExpired(); got != tt.want {
				t.Errorf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestInjectPassword(t *testing.T) {
	// A presigned RDS IAM token is a query string; $ must not be treated as a
	// regexp capture group expansion.
	got := injectPassword("host=db port=5432 %PASSWORD%", "X-Amz-Signature=abc$1def")
	expected := "host=db port=5432 password=X-Amz-Signature=abc$1def"
	if got != expected {
		t.Errorf("expected %q, got %q", expected, got)
	}
}

func TestPodIdentityAwsPostgreSQLRegionFromEnv(t *testing.T) {
	tests := map[string]struct {
		awsRegion        string
		envRegion        string
		envDefaultRegion string
		want             string
	}{
		"explicit awsRegion wins":      {awsRegion: "eu-west-1", envRegion: "us-east-1", envDefaultRegion: "us-east-2", want: "eu-west-1"},
		"falls back to AWS_REGION":     {envRegion: "us-east-1", want: "us-east-1"},
		"falls back to default region": {envDefaultRegion: "us-east-2", want: "us-east-2"},
		"AWS_REGION beats default":     {envRegion: "us-east-1", envDefaultRegion: "us-east-2", want: "us-east-1"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv("AWS_REGION", tt.envRegion)
			t.Setenv("AWS_DEFAULT_REGION", tt.envDefaultRegion)

			metadata := map[string]string{}
			for k, v := range testPodIdentityAwsPostgreSQLMetadata {
				metadata[k] = v
			}
			metadata["awsRegion"] = tt.awsRegion

			meta, _, err := parsePostgreSQLMetadata(logr.Discard(), &scalersconfig.ScalerConfig{
				TriggerMetadata: metadata,
				AuthParams:      map[string]string{"awsRoleArn": "arn:aws:iam::123456789012:role/keda"},
				PodIdentity:     kedav1alpha1.AuthPodIdentity{Provider: kedav1alpha1.PodIdentityProviderAws},
			})
			if err != nil {
				t.Fatal("Could not parse metadata:", err)
			}

			if meta.awsAuthContext.awsAuthorization.AwsRegion != tt.want {
				t.Errorf("Expected awsRegion %q and got %q", tt.want, meta.awsAuthContext.awsAuthorization.AwsRegion)
			}
		})
	}
}
