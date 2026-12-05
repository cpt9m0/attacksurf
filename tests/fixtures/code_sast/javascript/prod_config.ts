// Intentionally vulnerable TypeScript prod config fixture (#94).
export interface ProdConfig {
  debug: boolean;
  host: string;
}

export const prodConfig: ProdConfig = {
  debug: true,
  host: "api.example.com",
};
