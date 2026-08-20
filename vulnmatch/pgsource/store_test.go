package pgsource

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

//go:generate go tool mockgen -destination=mock_store_test.go -package=pgsource -source=store.go -self_package=github.com/el10savio/vulnemetry/vulnmatch/pgsource
//go:generate go tool mockgen -destination=mock_pgx_test.go -package=pgsource github.com/jackc/pgx/v5 Tx,Rows,Row

func testEntry() *osv.Entry {
	return &osv.Entry{
		ID: "GO-2021-0113",
		Affected: []osv.Affected{{
			Package: struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			}{Name: "golang.org/x/text", Ecosystem: "Go"},
			Ranges: []osv.Range{{Type: "SEMVER",
				Events: []osv.RangeEvent{{Introduced: "0"}, {Fixed: "0.3.7"}}}},
		}},
	}
}

func TestPopulateRollsBackOnFailure(t *testing.T) {
	type args struct {
		entries []*osv.Entry
		stamp   string
	}
	type want struct {
		written int
		err     string
	}

	oneEntry := args{entries: []*osv.Entry{testEntry()}, stamp: "stamp"}

	tests := []struct {
		name  string
		args  args
		mocks func(db *MockQuerier, tx *MockTx)
		want  want
	}{
		{
			name: "the transaction cannot be started",
			args: oneEntry,
			mocks: func(db *MockQuerier, _ *MockTx) {
				db.EXPECT().Begin(gomock.Any()).Return(nil, errors.New("too many connections"))
			},
			want: want{err: "begin: too many connections"},
		},
		{
			name: "the truncate fails",
			args: oneEntry,
			mocks: func(db *MockQuerier, tx *MockTx) {
				db.EXPECT().Begin(gomock.Any()).Return(tx, nil)
				tx.EXPECT().Exec(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(pgconnTag(), errors.New("deadlock detected"))
				tx.EXPECT().Rollback(gomock.Any()).Return(nil)
			},
			want: want{err: "truncate: deadlock detected"},
		},
		{
			name: "a copy fails midway",
			args: oneEntry,
			mocks: func(db *MockQuerier, tx *MockTx) {
				db.EXPECT().Begin(gomock.Any()).Return(tx, nil)
				tx.EXPECT().Exec(gomock.Any(), gomock.Any(), gomock.Any()).Return(pgconnTag(), nil)
				tx.EXPECT().CopyFrom(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(int64(0), errors.New("connection reset"))
				tx.EXPECT().Rollback(gomock.Any()).Return(nil)
			},
			want: want{err: "copy into affected: connection reset"},
		},
		{
			name: "the meta row cannot be written",
			args: oneEntry,
			mocks: func(db *MockQuerier, tx *MockTx) {
				db.EXPECT().Begin(gomock.Any()).Return(tx, nil)
				gomock.InOrder(
					tx.EXPECT().Exec(gomock.Any(), gomock.Any(), gomock.Any()).Return(pgconnTag(), nil),
					tx.EXPECT().Exec(gomock.Any(), gomock.Any(), gomock.Any()).
						Return(pgconnTag(), errors.New("check constraint violated")),
				)
				tx.EXPECT().CopyFrom(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(int64(1), nil).AnyTimes()
				tx.EXPECT().Rollback(gomock.Any()).Return(nil)
			},
			want: want{err: "write meta: check constraint violated"},
		},
		{
			name: "the commit fails",
			args: oneEntry,
			mocks: func(db *MockQuerier, tx *MockTx) {
				db.EXPECT().Begin(gomock.Any()).Return(tx, nil)
				tx.EXPECT().Exec(gomock.Any(), gomock.Any(), gomock.Any()).Return(pgconnTag(), nil).AnyTimes()
				tx.EXPECT().CopyFrom(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(int64(1), nil).AnyTimes()
				tx.EXPECT().Commit(gomock.Any()).Return(errors.New("server closed the connection"))
				tx.EXPECT().Rollback(gomock.Any()).Return(nil)
			},
			want: want{err: "commit: server closed the connection"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			db := NewMockQuerier(ctrl)
			tx := NewMockTx(ctrl)
			tt.mocks(db, tx)

			var got want
			n, err := newQueryStore(db).Populate(context.Background(),
				tt.args.entries, nil, tt.args.stamp)
			got.written = n
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRecordsFor(t *testing.T) {
	type args struct {
		modules []string
	}
	type want struct {
		records int
		nilMap  bool
		err     string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(db *MockQuerier, rows *MockRows)
		want  want
	}{
		{
			name: "the query itself fails",
			args: args{modules: []string{"golang.org/x/text"}},
			mocks: func(db *MockQuerier, _ *MockRows) {
				db.EXPECT().Query(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, errors.New(`relation "affected" does not exist`))
			},
			want: want{nilMap: true, err: `query affected: relation "affected" does not exist`},
		},
		{
			name: "a row cannot be scanned",
			args: args{modules: []string{"m"}},
			mocks: func(db *MockQuerier, rows *MockRows) {
				db.EXPECT().Query(gomock.Any(), gomock.Any(), gomock.Any()).Return(rows, nil)
				rows.EXPECT().Next().Return(true)
				rows.EXPECT().Scan(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(errors.New("cannot scan NULL into *string"))
				rows.EXPECT().Close()
			},
			want: want{nilMap: true, err: "scan affected: cannot scan NULL into *string"},
		},
		{
			name: "iteration fails part-way through",
			args: args{modules: []string{"m"}},
			mocks: func(db *MockQuerier, rows *MockRows) {
				db.EXPECT().Query(gomock.Any(), gomock.Any(), gomock.Any()).Return(rows, nil)
				rows.EXPECT().Next().Return(false)
				rows.EXPECT().Close()
				rows.EXPECT().Err().Return(errors.New("connection lost mid-result"))
			},
			want: want{nilMap: true, err: "iterate affected: connection lost mid-result"},
		},
		{
			name: "no modules means no query",
			args: args{modules: nil},
			mocks: func(db *MockQuerier, _ *MockRows) {
				db.EXPECT().Query(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
			},
			want: want{nilMap: true},
		},
		{
			name: "nothing matching skips the follow-up queries",
			args: args{modules: []string{"example.com/never-vulnerable"}},
			mocks: func(db *MockQuerier, rows *MockRows) {
				db.EXPECT().Query(gomock.Any(), gomock.Any(), gomock.Any()).Return(rows, nil).Times(1)
				rows.EXPECT().Next().Return(false)
				rows.EXPECT().Close()
				rows.EXPECT().Err().Return(nil)
			},
			want: want{nilMap: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			db := NewMockQuerier(ctrl)
			rows := NewMockRows(ctrl)
			tt.mocks(db, rows)

			recs, err := newQueryStore(db).RecordsFor(context.Background(), tt.args.modules)

			got := want{records: len(recs), nilMap: recs == nil}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMetaReadsReportFailures(t *testing.T) {
	type args struct{}
	type want struct {
		entries   int
		populated bool
		err       string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(db *MockQuerier, row *MockRow)
		call  func(s *Store) (int, bool, error)
		want  want
	}{
		{
			name: "Entries surfaces a missing meta row",
			args: args{},
			mocks: func(db *MockQuerier, row *MockRow) {
				db.EXPECT().QueryRow(gomock.Any(), gomock.Any()).Return(row)
				row.EXPECT().Scan(gomock.Any()).Return(pgx.ErrNoRows)
			},
			call: func(s *Store) (int, bool, error) {
				n, err := s.Entries(context.Background())
				return n, false, err
			},
			want: want{err: "read vulndb meta: no rows in result set"},
		},
		{
			name: "IsPopulated surfaces an unreachable database",
			args: args{},
			mocks: func(db *MockQuerier, row *MockRow) {
				db.EXPECT().QueryRow(gomock.Any(), gomock.Any()).Return(row)
				row.EXPECT().Scan(gomock.Any()).Return(errors.New("connection refused"))
			},
			call: func(s *Store) (int, bool, error) {
				ok, err := s.IsPopulated(context.Background())
				return 0, ok, err
			},
			want: want{err: "read vulndb meta: connection refused"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			db := NewMockQuerier(ctrl)
			row := NewMockRow(ctrl)
			tt.mocks(db, row)

			entries, populated, err := tt.call(newQueryStore(db))

			got := want{entries: entries, populated: populated}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func pgconnTag() pgconn.CommandTag { return pgconn.CommandTag{} }
