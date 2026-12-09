module.exports = {
    clearMocks: true,
    moduleFileExtensions: ['ts', 'js'],
    setupFiles: ['<rootDir>/jest.setup-forge-navigator.cjs'],
    roots: ['<rootDir>/src', '<rootDir>/cdk'],
    testEnvironment: 'node',
    transform: {
        '^.+\\.ts$': ['ts-jest', { tsconfig: 'tsconfig.test.json' }],
    },
};
